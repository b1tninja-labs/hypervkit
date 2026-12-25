use super::*;
use crate::proto::timesync::{self, ClockSource, TimeSample};
use crate::proto::{HEARTBEAT_CLASS, KVP_CLASS, SHUTDOWN_CLASS, TIMESYNC_CLASS};
use hypervkit_vmbus_protocol::SparseMemory;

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
fn guest_reply(send: &Ring, memory: &mut SparseMemory, msg_type: u16, status: u32, payload: &[u8]) {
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
        log.iter().any(|l| l == "ic shutdown written: true"),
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
    let negotiate = ic::negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(3, 0)]).unwrap();
    guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0, &negotiate);
    let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert!(log.iter().any(|l| l == "ic heartbeat written: true"));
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
        assert!(log.iter().any(|l| l == "ic timesync written: true"));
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

// ---------------------------------------------------------------------------------------------------------------
// The Windows-shaped profile (docs/ghidra-icsvc-findings.md sections 3 to 6: confirmed by decompile; no Windows guest
// has run, so every guest reply below is scripted from the findings, not observed)
// ---------------------------------------------------------------------------------------------------------------

/// A guest reply with no payload (the Windows shutdown reply), written to the guest's send ring.
fn guest_reply_header_only(send: &Ring, memory: &mut SparseMemory, msg_type: u16, status: u32) {
    let mut header = IcHeader::request(msg_type, 0, 1);
    header.flags = 5;
    header.status = status;
    assert!(send.write(memory, &pipe_packet(&header.to_bytes())));
}

fn windows_channel(kind: IcKind) -> (IcChannel, SparseMemory, Ring, Ring) {
    let (channel, memory, send, recv) = channel(kind);
    (
        channel.with_profile(IcProfile::WindowsShaped),
        memory,
        send,
        recv,
    )
}

/// A fixed clock that is not the legacy constant.
#[derive(Debug)]
struct TestClock;

impl ClockSource for TestClock {
    fn host_utc(&self) -> u64 {
        133_700_000_000_000_000
    }
    fn reference_time(&self) -> u64 {
        1234
    }
}

/// Negotiates a Windows-shaped channel: the guest chooses frame 3.0 and `message`. Returns what the host sent first.
fn windows_negotiated(
    kind: IcKind,
    clock: bool,
    message: (u16, u16),
) -> (IcChannel, SparseMemory, Ring, Ring, IcResults, Vec<String>) {
    let (mut channel, mut memory, send, recv) = windows_channel(kind);
    if clock {
        channel = channel.with_clock(Arc::new(TestClock));
    }
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let later = Duration::from_secs(2);
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    let first = recv.read(&mut memory);
    let header = IcHeader::parse_prefix(&first[0][IC_AT..]).unwrap();
    assert_eq!(
        (header.msg_type, header.frame, header.message),
        (
            ic::NEGOTIATE_TYPE,
            IcVersion::new(0, 0),
            IcVersion::new(0, 0)
        ),
        "findings section 3: the guest drops a negotiation whose header versions are not 0.0 and 0.0"
    );
    let reply = ic::negotiate::build(
        &[IcVersion::new(3, 0)],
        &[IcVersion::new(message.0, message.1)],
    )
    .unwrap();
    guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0, &reply);
    let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
    (channel, memory, send, recv, results, log)
}

#[test]
fn the_default_channel_still_negotiates_with_frame_1_0_and_the_linux_offers() {
    let (mut channel, mut memory, _, recv) = channel(IcKind::TimeSync);
    assert_eq!(channel.profile(), IcProfile::LinuxObserved);
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    step(
        &mut channel,
        &mut memory,
        Duration::from_secs(2),
        &mut results,
        &mut signals,
    );
    let request = recv.read(&mut memory);
    let header = IcHeader::parse_prefix(&request[0][IC_AT..]).unwrap();
    assert_eq!(
        (header.frame, header.message),
        (IcVersion::new(1, 0), IcVersion::new(0, 0))
    );
    let offered = ic::negotiate::parse(payload_of(&header, &request[0][IC_AT..])).unwrap();
    assert_eq!(
        offered.1,
        [IcVersion::new(3, 0), IcVersion::new(4, 0)],
        "Linux offers 3.0 and 4.0 for time sync"
    );
}

#[test]
fn a_windows_time_sync_channel_offers_4_0_only_and_sends_a_24_byte_sample_from_its_clock() {
    let (mut channel, mut memory, send, recv, mut results, log) =
        windows_negotiated(IcKind::TimeSync, true, (4, 0));
    assert!(
        log.iter().any(|l| l == "ic timesync written: true"),
        "{log:?}"
    );
    assert_eq!(channel.stage, 2);
    let request = recv.read(&mut memory);
    let header = IcHeader::parse_prefix(&request[0][IC_AT..]).unwrap();
    assert_eq!(
        (header.msg_type, header.frame, header.message),
        (TIMESYNC_TYPE, IcVersion::new(3, 0), IcVersion::new(4, 0))
    );
    let payload = payload_of(&header, &request[0][IC_AT..]);
    assert_eq!(payload.len(), 24);
    let sample = TimeSample::from_payload_for(IcProfile::WindowsShaped, payload).unwrap();
    assert_eq!(
        (sample.parent_time, sample.reference_time, sample.flags),
        (133_700_000_000_000_000, 1234, timesync::FLAG_SAMPLE),
        "the sample comes from the supplied clock, as flags 2: no clock step without the owner's word"
    );
    assert_ne!(sample.parent_time, timesync::LEGACY_PARENT_TIME);
    // The guest echoes the 24 bytes with status 0.
    guest_reply(&send, &mut memory, TIMESYNC_TYPE, 0, payload);
    let (mut signals, later) = (Signals(Vec::new()), Duration::from_secs(2));
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(channel.stage, 3);
    assert!(results.timesync_ok);
}

#[test]
fn a_windows_time_sync_offer_is_4_0_only() {
    let (mut channel, mut memory, _, recv) = windows_channel(IcKind::TimeSync);
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    step(
        &mut channel,
        &mut memory,
        Duration::from_secs(2),
        &mut results,
        &mut signals,
    );
    let request = recv.read(&mut memory);
    let header = IcHeader::parse_prefix(&request[0][IC_AT..]).unwrap();
    let offered = ic::negotiate::parse(payload_of(&header, &request[0][IC_AT..])).unwrap();
    // The host's own list (`ic-host-side-ghidra-2026-12-20.md` section 3): 1.0, 3.0 and 4.0; a guest that lists 4.0 only still
    // matches it.
    assert_eq!(
        offered.1,
        [
            IcVersion::new(1, 0),
            IcVersion::new(3, 0),
            IcVersion::new(4, 0)
        ]
    );
    assert_eq!(offered.0, [IcVersion::new(1, 0), IcVersion::new(3, 0)]);
    assert_eq!(
        ic::negotiate::pick(&offered.1, &[IcVersion::new(4, 0)]),
        Some(IcVersion::new(4, 0))
    );
}

#[test]
fn a_windows_time_sync_channel_without_a_clock_sends_no_sample() {
    let (channel, mut memory, _, recv, results, log) =
        windows_negotiated(IcKind::TimeSync, false, (4, 0));
    assert_eq!(channel.stage, 1, "negotiated but nothing sent");
    assert!(recv.read(&mut memory).is_empty());
    assert!(log.iter().any(|l| l.contains("no clock source")), "{log:?}");
    assert!(!results.timesync_ok);
}

#[test]
fn a_windows_time_sync_echo_that_is_not_24_bytes_is_not_a_success() {
    let (mut channel, mut memory, send, recv, mut results, _) =
        windows_negotiated(IcKind::TimeSync, true, (4, 0));
    recv.read(&mut memory);
    guest_reply(&send, &mut memory, TIMESYNC_TYPE, 0, &[1; 22]);
    let mut signals = Signals(Vec::new());
    step(
        &mut channel,
        &mut memory,
        Duration::from_secs(2),
        &mut results,
        &mut signals,
    );
    assert_eq!(channel.stage, 3);
    assert!(!results.timesync_ok);
}

#[test]
fn a_windows_heartbeat_channel_sends_16_bytes_with_seq_1_and_reads_a_16_byte_reply() {
    let (mut channel, mut memory, send, recv, mut results, log) =
        windows_negotiated(IcKind::Heartbeat, false, (3, 0));
    assert!(
        log.iter().any(|l| l == "ic heartbeat written: true"),
        "{log:?}"
    );
    let request = recv.read(&mut memory);
    let header = IcHeader::parse_prefix(&request[0][IC_AT..]).unwrap();
    assert_eq!(
        (header.frame, header.message),
        (IcVersion::new(3, 0), IcVersion::new(3, 0)),
        "the negotiated pair, not zeros"
    );
    let payload = payload_of(&header, &request[0][IC_AT..]);
    assert_eq!(payload.len(), 16);
    assert!(ic::heartbeat::is_valid_request_for(
        IcProfile::WindowsShaped,
        payload
    ));
    assert_eq!(
        ic::heartbeat::seq_for(IcProfile::WindowsShaped, payload),
        Ok(2),
        "the host's counter adds 2 before the first send"
    );
    // The guest replies with 16 bytes: request + 1, state 1.
    let mut reply = vec![0u8; 16];
    reply[..8].copy_from_slice(&3u64.to_le_bytes());
    reply[8..12].copy_from_slice(&1u32.to_le_bytes());
    guest_reply(&send, &mut memory, ic::heartbeat::MESSAGE_TYPE, 0, &reply);
    let mut signals = Signals(Vec::new());
    step(
        &mut channel,
        &mut memory,
        Duration::from_secs(2),
        &mut results,
        &mut signals,
    );
    assert_eq!(channel.stage, 3);
    assert_eq!(results.heartbeat_reply, Some(3));
}

#[test]
fn a_windows_negotiation_with_no_common_version_leaves_the_channel_waiting() {
    for kind in [IcKind::Heartbeat, IcKind::TimeSync] {
        let (mut channel, mut memory, send, recv) = windows_channel(kind);
        channel = channel.with_clock(Arc::new(TestClock));
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        recv.read(&mut memory);
        guest_reply(
            &send,
            &mut memory,
            ic::NEGOTIATE_TYPE,
            0,
            &ic::negotiate::failure_reply_payload(),
        );
        let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert!(
            log.iter().any(|l| l.contains("no common version")),
            "{kind:?}: {log:?}"
        );
        assert_eq!(channel.stage, 1);
        assert!(recv.read(&mut memory).is_empty(), "nothing is sent");
        assert_eq!(results, IcResults::default());
    }
}

#[test]
fn a_windows_shutdown_channel_sends_utf16_with_the_negotiated_versions_and_reads_a_header_only_reply()
 {
    let (mut channel, mut memory, send, recv, mut results, _) =
        windows_negotiated(IcKind::Shutdown, false, (3, 2));
    assert_eq!(channel.stage, 3);
    assert!(results.shutdown_negotiated);
    channel.request_shutdown();
    let mut signals = Signals(Vec::new());
    let later = Duration::from_secs(5);
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    let packets = recv.read(&mut memory);
    let header = IcHeader::parse_prefix(&packets[0][IC_AT..]).unwrap();
    assert_eq!(
        (header.frame, header.message),
        (IcVersion::new(3, 0), IcVersion::new(3, 2))
    );
    let payload = payload_of(&header, &packets[0][IC_AT..]);
    let request =
        ic::shutdown::ShutdownRequest::from_payload_for(IcProfile::WindowsShaped, payload).unwrap();
    assert_eq!(request.message, "hvmkit shutdown request");
    assert_eq!(&payload[12..14], &u16::from(b'h').to_le_bytes());
    // The guest answers with no payload and a status.
    guest_reply_header_only(&send, &mut memory, ic::shutdown::MESSAGE_TYPE, 0);
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(channel.stage, 5);
    assert_eq!(results.shutdown_reply, Some(0));
}

#[test]
fn a_windows_shutdown_refusal_status_is_recorded_from_a_header_only_reply() {
    let (mut channel, mut memory, send, _, mut results, _) =
        windows_negotiated(IcKind::Shutdown, false, (3, 2));
    channel.request_shutdown();
    let mut signals = Signals(Vec::new());
    let later = Duration::from_secs(5);
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    guest_reply_header_only(&send, &mut memory, ic::shutdown::MESSAGE_TYPE, 0x8007_0032);
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(results.shutdown_reply, Some(0x8007_0032));
}

#[test]
fn a_shutdown_negotiation_reply_of_two_zero_counts_is_logged_as_no_common_version() {
    // The same note on the host-driven path, for either profile (the log is the only change there).
    let (mut channel, mut memory, send, recv) = channel(IcKind::Shutdown);
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let later = Duration::from_secs(2);
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    recv.read(&mut memory);
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &ic::negotiate::failure_reply_payload(),
    );
    let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert!(
        log.iter().any(|l| l.contains("no common version")),
        "{log:?}"
    );
    assert_eq!(channel.stage, 1);
    assert!(!results.shutdown_negotiated);
}

fn negotiation_reply() -> Vec<u8> {
    ic::negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(3, 0)]).unwrap()
}

#[test]
fn an_engine_channel_negotiates_then_queues_packets_and_sends_nothing_of_its_own() {
    let (channel, mut memory, send, recv) = channel(IcKind::Heartbeat);
    let mut channel = channel.with_profile(IcProfile::WindowsShaped).with_engine();
    assert!(channel.is_engine());
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let at = Duration::from_secs(2);
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    assert_eq!(recv.read(&mut memory).len(), 1, "the negotiation request");
    assert_eq!(channel.take_negotiated(), None);
    // A packet before the negotiation reply is ignored.
    guest_reply(&send, &mut memory, ic::heartbeat::MESSAGE_TYPE, 0, &[0; 16]);
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    assert!(channel.take_inbox().is_empty());
    assert_eq!(channel.stage, 1);
    // The reply fixes the versions, once, and the channel stays idle at stage 3: no heartbeat of its own.
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &negotiation_reply(),
    );
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    assert_eq!(channel.stage, 3);
    let v = IcVersions {
        frame: IcVersion::new(3, 0),
        message: IcVersion::new(3, 0),
    };
    assert_eq!(channel.take_negotiated(), Some(v));
    assert_eq!(channel.take_negotiated(), None);
    assert!(recv.read(&mut memory).is_empty());
    // Everything after goes to the inbox, trimmed to its header's size when it has one; garbage as it is.
    guest_reply(&send, &mut memory, ic::heartbeat::MESSAGE_TYPE, 0, &[7; 16]);
    assert!(send.write(&mut memory, &pipe_packet(&[1, 2, 3])));
    assert!(send.write(&mut memory, &pipe_packet(&[])));
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    let inbox = channel.take_inbox();
    assert_eq!(inbox.len(), 3);
    assert_eq!(inbox[0].len(), ic::HEADER_SIZE + 16);
    assert_eq!(
        inbox[1][..3],
        [1, 2, 3],
        "the ring pads a packet to 8 bytes"
    );
    assert!(inbox[2].is_empty());
    assert!(channel.take_inbox().is_empty());
    assert_eq!(results, IcResults::default());
}

#[test]
fn an_engine_shutdown_channel_does_not_send_its_own_request_and_reports_a_wish_once() {
    let (channel, mut memory, send, recv) = channel(IcKind::Shutdown);
    let mut channel = channel.with_profile(IcProfile::WindowsShaped).with_engine();
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let at = Duration::from_secs(2);
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    recv.read(&mut memory);
    channel.request_shutdown();
    assert!(
        !channel.take_shutdown_wanted(at),
        "not before the negotiation"
    );
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &negotiation_reply(),
    );
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    assert!(results.shutdown_negotiated);
    assert!(channel.take_negotiated().is_some());
    assert!(
        recv.read(&mut memory).is_empty(),
        "the engine, not the channel, sends it"
    );
    assert!(channel.take_shutdown_wanted(at));
    assert!(!channel.take_shutdown_wanted(at));
    // A channel that is not under the engine never reports one.
    let (mut plain, _, _, _) = self::channel(IcKind::Shutdown);
    plain.request_shutdown();
    assert!(!plain.take_shutdown_wanted(at));
}

#[test]
fn send_ic_writes_behind_a_pipe_header_and_signals_even_when_the_ring_is_full() {
    let (mut channel, mut memory, _, recv) = channel(IcKind::Heartbeat);
    let (mut log, mut signals) = (Vec::new(), Signals(Vec::new()));
    let packet = ic::write_packet(&IcHeader::request(1, 4, 9), &[1, 2, 3, 4]).unwrap();
    assert!(channel.send_ic(&mut memory, &packet, &mut log, &mut signals.call()));
    let read = recv.read(&mut memory);
    assert_eq!(read.len(), 1);
    assert_eq!(read[0][16..], pipe_packet(&packet)[..]);
    let big = vec![0u8; 20_000];
    assert!(!channel.send_ic(&mut memory, &big, &mut log, &mut signals.call()));
    assert_eq!(signals.0, [2, 2]);
    assert!(log.iter().any(|l| l.contains("engine send written: false")));
}

// ==== survivors3: round 3 of the mutation audit (docs/mutation-audit-round3-2026-12-20.md); appended, nothing above touched ====

#[test]
fn past_the_log_cap_a_negotiation_reply_is_logged_only_when_it_is_accepted_with_a_pair() {
    // services.rs:705 `log_it || (header.status == 0 && chosen.is_some())` -> `... || (status == 0 || chosen.is_some())`.
    // After MAX_LOGGED_PACKETS packets log_it is false: a refusal that still carries a parsable pair, and an accepted
    // reply with no parsable pair, must stay silent; an accepted reply with a pair is logged.
    let (mut channel, mut memory, send, _) = channel(IcKind::Shutdown);
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let later = Duration::from_secs(2);
    channel.request_shutdown();
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(channel.stage, 1);
    // Packets too short for an IC header use up the log budget, one line each.
    for _ in 0..MAX_LOGGED_PACKETS {
        assert!(send.write(&mut memory, &[0; 8]));
    }
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(channel.logged_packets, MAX_LOGGED_PACKETS);
    let reply = ic::negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(3, 0)]).unwrap();
    let negotiation_lines = |log: &[String]| {
        log.iter()
            .filter(|l| l.contains("negotiation reply status"))
            .count()
    };
    // Refused (status nonzero) with a pair: nothing.
    guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0x8000_4005, &reply);
    let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(negotiation_lines(&log), 0, "{log:?}");
    assert_eq!(channel.stage, 1);
    // Accepted (status 0) but with a payload that holds no pair: nothing.
    guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0, &[0; 4]);
    let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(negotiation_lines(&log), 0, "{log:?}");
    assert_eq!(channel.stage, 1);
    // Accepted with a pair: logged, and the channel is negotiated.
    guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, 0, &reply);
    let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(negotiation_lines(&log), 1, "{log:?}");
    assert!(results.shutdown_negotiated);
}

// ---------------------------------------------------------------------------------------------------------------
// Host-shaped behaviours (`docs/ic-host-side-ghidra-2026-12-20.md`; from decompile, no Windows guest run)
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_windows_offers_are_the_host_lists_and_the_linux_offers_did_not_move() {
    let v = IcVersion::new;
    assert_eq!(
        IcKind::Heartbeat.message_versions_for(IcProfile::WindowsShaped),
        [v(3, 0), v(3, 1)]
    );
    assert_eq!(
        IcKind::TimeSync.message_versions_for(IcProfile::WindowsShaped),
        [v(1, 0), v(3, 0), v(4, 0)]
    );
    assert_eq!(
        IcKind::Shutdown.message_versions_for(IcProfile::WindowsShaped),
        [v(1, 0), v(3, 0), v(3, 1), v(3, 2)]
    );
    assert_eq!(
        IcKind::Kvp.message_versions_for(IcProfile::WindowsShaped),
        [v(3, 0), v(4, 0), v(5, 0)]
    );
    for kind in [IcKind::Heartbeat, IcKind::TimeSync] {
        assert_eq!(
            kind.message_versions_for(IcProfile::LinuxObserved),
            [v(3, 0), v(4, 0)]
        );
    }
}

fn two_version_reply() -> Vec<u8> {
    ic::negotiate::build(
        &[IcVersion::new(3, 0)],
        &[IcVersion::new(3, 0), IcVersion::new(3, 1)],
    )
    .unwrap()
}

#[test]
fn a_strict_channel_refuses_a_negotiation_reply_with_two_versions_and_a_lenient_one_takes_the_first()
 {
    for kind in [IcKind::Heartbeat, IcKind::Shutdown] {
        for strict in [true, false] {
            let (channel, mut memory, send, recv) = channel(kind);
            let mut channel = channel.with_profile(IcProfile::WindowsShaped).with_engine();
            if strict {
                channel = channel.with_strict_receive();
            }
            let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
            let at = Duration::from_secs(2);
            step(&mut channel, &mut memory, at, &mut results, &mut signals);
            recv.read(&mut memory);
            guest_reply(
                &send,
                &mut memory,
                ic::NEGOTIATE_TYPE,
                0,
                &two_version_reply(),
            );
            step(&mut channel, &mut memory, at, &mut results, &mut signals);
            assert_eq!(
                channel.stage,
                if strict { 1 } else { 3 },
                "{kind:?} strict {strict}"
            );
            assert_eq!(channel.take_negotiated().is_some(), !strict);
        }
    }
    // The Linux profile ignores the switch.
    let (channel, mut memory, send, recv) = channel(IcKind::Shutdown);
    let mut channel = channel.with_strict_receive();
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let at = Duration::from_secs(2);
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    recv.read(&mut memory);
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &two_version_reply(),
    );
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    assert_eq!(channel.stage, 3);
}

#[test]
fn the_inbox_keeps_every_message_of_a_read_for_the_strict_engine_and_the_first_for_the_old_path() {
    let (channel, mut memory, send, recv) = channel(IcKind::Heartbeat);
    let mut channel = channel.with_profile(IcProfile::WindowsShaped).with_engine();
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let at = Duration::from_secs(2);
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    recv.read(&mut memory);
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &negotiation_reply(),
    );
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    let one = |seq: u8| {
        let mut h = IcHeader::request(ic::heartbeat::MESSAGE_TYPE, 16, seq);
        h.flags = 5;
        let mut m = ic::write_packet(&h, &[seq; 16]).unwrap();
        m.truncate(ic::HEADER_SIZE + 16);
        m
    };
    let both = [one(1), one(2)].concat();
    assert!(send.write(&mut memory, &pipe_packet(&both)));
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    let split: Vec<Vec<u8>> = {
        let mut c = channel.clone();
        c.take_inbox_messages()
    };
    assert_eq!(split.len(), 1);
    assert_eq!(
        split[0][..both.len()],
        both[..],
        "both messages, back to back"
    );
    assert_eq!(
        ic::split_packets(&split[0]).count(),
        2,
        "ring padding is not a message"
    );
    let old = channel.take_inbox();
    assert_eq!(
        old,
        [one(1)],
        "the old path hands over the first message only"
    );
}

#[test]
fn a_renegotiating_channel_goes_back_to_the_negotiation_request() {
    let (channel, mut memory, send, recv) = channel(IcKind::Heartbeat);
    let mut channel = channel.with_profile(IcProfile::WindowsShaped).with_engine();
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let at = Duration::from_secs(2);
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    recv.read(&mut memory);
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &negotiation_reply(),
    );
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    assert_eq!(channel.stage, 3);
    let later = Duration::from_secs(40);
    channel.renegotiate(later);
    assert_eq!(channel.stage, 0);
    assert_eq!(channel.take_negotiated(), None);
    assert!(channel.take_inbox().is_empty());
    assert_eq!(
        channel.negotiation_due(),
        Some(later + Duration::from_nanos(1))
    );
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(channel.stage, 0, "not before the instant it is due");
    let later = later + Duration::from_millis(1);
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(channel.stage, 1, "the negotiation request goes out again");
    let packets = recv.read(&mut memory);
    assert_eq!(packets.len(), 1);
    let h = IcHeader::parse_prefix(&packets[0][IC_AT..]).unwrap();
    assert_eq!(h.msg_type, ic::NEGOTIATE_TYPE);
}

fn heartbeat_host(
    policy: crate::engine::HostPolicy,
) -> (EngineHost, IcChannel, SparseMemory, Ring, Ring) {
    let (channel, mut memory, send, recv) = channel(IcKind::Heartbeat);
    let mut channel = channel.with_profile(IcProfile::WindowsShaped).with_engine();
    let mut host = EngineHost::new(
        EngineConfig {
            heartbeat_interval_ms: 2_000,
            timesync_interval_ms: 0,
            kvp_harvest_interval_ms: 0,
            host_policy: policy,
            ..EngineConfig::default()
        },
        None,
    );
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let at = Duration::from_secs(2);
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    recv.read(&mut memory);
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &negotiation_reply(),
    );
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    let mut chans = [channel];
    let mut log = Vec::new();
    host.step(
        &mut chans,
        &mut memory,
        at,
        &mut results,
        &mut log,
        &mut signals.call(),
    );
    let [channel] = chans;
    (host, channel, memory, send, recv)
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_bad_heartbeat_reply_makes_the_host_negotiate_again_and_a_wrong_sequence_does_not() {
    let policy = crate::engine::HostPolicy {
        heartbeat_backoff: true,
        ..crate::engine::HostPolicy::OFF
    };
    let (mut host, channel, mut memory, send, recv) = heartbeat_host(policy);
    let mut chans = [channel];
    let (mut results, mut signals, mut log) =
        (IcResults::default(), Signals(Vec::new()), Vec::new());
    let wrote = recv.read(&mut memory);
    assert_eq!(
        wrote.len(),
        1,
        "the first request went out with the negotiation"
    );
    let h = IcHeader::parse_prefix(&wrote[0][IC_AT..]).unwrap();
    let hb_reply = |seq: u64, len: usize| {
        let mut payload = vec![0u8; len];
        payload[..8].copy_from_slice(&seq.to_le_bytes());
        let mut rh = h.reply(u16::try_from(len).unwrap(), 0);
        rh.status = 0;
        let mut m = rh.to_bytes().to_vec();
        m.extend_from_slice(&payload);
        m
    };
    // A wrong sequence: counted, the channel stays negotiated.
    assert!(send.write(&mut memory, &pipe_packet(&hb_reply(99, 16))));
    let at = Duration::from_millis(2_100);
    chans[0].service(&mut memory, at, &mut results, &mut log, &mut signals.call());
    host.step(
        &mut chans,
        &mut memory,
        at,
        &mut results,
        &mut log,
        &mut signals.call(),
    );
    assert_eq!(chans[0].stage, 3);
    assert_eq!(host.report().stats.disconnects, 0);
    assert_eq!(host.report().stats.bad_replies, 1);
    // The next request goes out at the tick after the failure; answer it with a 17-byte reply: a disconnect.
    let at = Duration::from_millis(4_100);
    host.step(
        &mut chans,
        &mut memory,
        at,
        &mut results,
        &mut log,
        &mut signals.call(),
    );
    let wrote = recv.read(&mut memory);
    assert_eq!(wrote.len(), 1);
    let h = IcHeader::parse_prefix(&wrote[0][IC_AT..]).unwrap();
    let seq = ic::heartbeat::seq_for(IcProfile::WindowsShaped, payload_of(&h, &wrote[0][IC_AT..]))
        .unwrap();
    let mut payload = vec![0u8; 17];
    payload[..8].copy_from_slice(&(seq + 1).to_le_bytes());
    let mut m = h.reply(17, 0).to_bytes().to_vec();
    m.extend_from_slice(&payload);
    assert!(send.write(&mut memory, &pipe_packet(&m)));
    let at = Duration::from_millis(4_200);
    chans[0].service(&mut memory, at, &mut results, &mut log, &mut signals.call());
    host.step(
        &mut chans,
        &mut memory,
        at,
        &mut results,
        &mut log,
        &mut signals.call(),
    );
    assert_eq!(host.report().stats.disconnects, 1);
    assert_eq!(chans[0].stage, 0, "back to the negotiation");
    assert!(
        host.report()
            .log
            .iter()
            .any(|l| l.contains("disconnected for a new negotiation")
                && l.contains("longer than 16")),
        "{:?}",
        host.report().log
    );
    // The negotiation request goes out again on a later pass, and the answer starts a new heartbeat at once.
    let at = Duration::from_millis(4_600);
    chans[0].service(&mut memory, at, &mut results, &mut log, &mut signals.call());
    assert_eq!(chans[0].stage, 1);
    let wrote = recv.read(&mut memory);
    assert_eq!(wrote.len(), 1);
    assert_eq!(
        IcHeader::parse_prefix(&wrote[0][IC_AT..]).unwrap().msg_type,
        ic::NEGOTIATE_TYPE
    );
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &negotiation_reply(),
    );
    chans[0].service(&mut memory, at, &mut results, &mut log, &mut signals.call());
    host.step(
        &mut chans,
        &mut memory,
        at,
        &mut results,
        &mut log,
        &mut signals.call(),
    );
    let wrote = recv.read(&mut memory);
    assert_eq!(
        wrote.len(),
        1,
        "a heartbeat right after the new negotiation"
    );
    assert_eq!(
        IcHeader::parse_prefix(&wrote[0][IC_AT..]).unwrap().msg_type,
        ic::heartbeat::MESSAGE_TYPE
    );
}

// ---- immediate negotiation: begin (own block) ----

fn requests_in(recv: &Ring, memory: &mut SparseMemory) -> Vec<u16> {
    recv.read(memory)
        .iter()
        .map(|p| IcHeader::parse_prefix(&p[IC_AT..]).unwrap().msg_type)
        .collect()
}

#[test]
fn an_immediate_channel_sends_the_request_at_the_instant_it_opened_and_retries_every_sixty_seconds()
{
    let (channel, mut memory, send, recv) = windows_channel(IcKind::Heartbeat);
    let mut channel = channel.with_engine().with_immediate_negotiation();
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let opened = Duration::from_secs(1);
    assert_eq!(channel.negotiation_due(), Some(opened));
    step(
        &mut channel,
        &mut memory,
        opened,
        &mut results,
        &mut signals,
    );
    assert_eq!(channel.stage, 1, "sent with no delay");
    assert_eq!(requests_in(&recv, &mut memory), [ic::NEGOTIATE_TYPE]);
    assert_eq!(
        channel.negotiation_due(),
        Some(opened + HOST_NEGOTIATE_RETRY),
        "the retry is the next due time"
    );
    // Not before the sixty seconds are spent.
    let almost = (opened + HOST_NEGOTIATE_RETRY)
        .checked_sub(Duration::from_nanos(1))
        .unwrap();
    step(
        &mut channel,
        &mut memory,
        almost,
        &mut results,
        &mut signals,
    );
    assert!(requests_in(&recv, &mut memory).is_empty());
    // At sixty seconds it is written again, with the log saying so, and sixty more seconds are counted from there.
    let at = opened + HOST_NEGOTIATE_RETRY;
    let log = step(&mut channel, &mut memory, at, &mut results, &mut signals);
    assert!(
        log.iter().any(|l| l.contains("negotiation timed out")),
        "{log:?}"
    );
    assert_eq!(requests_in(&recv, &mut memory), [ic::NEGOTIATE_TYPE]);
    assert_eq!(channel.stage, 1);
    assert_eq!(channel.negotiation_due(), Some(at + HOST_NEGOTIATE_RETRY));
    let again = at + HOST_NEGOTIATE_RETRY;
    step(&mut channel, &mut memory, again, &mut results, &mut signals);
    assert_eq!(requests_in(&recv, &mut memory), [ic::NEGOTIATE_TYPE]);
    // The reply ends it: no more requests and nothing due.
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &negotiation_reply(),
    );
    step(&mut channel, &mut memory, again, &mut results, &mut signals);
    assert_eq!(channel.stage, 3);
    assert_eq!(channel.negotiation_due(), None);
    let much_later = again + HOST_NEGOTIATE_RETRY * 10;
    step(
        &mut channel,
        &mut memory,
        much_later,
        &mut results,
        &mut signals,
    );
    assert!(requests_in(&recv, &mut memory).is_empty());
}

#[test]
fn a_renegotiating_immediate_channel_sends_at_the_instant_and_counts_its_retry_from_there() {
    let (channel, mut memory, send, recv) = windows_channel(IcKind::Heartbeat);
    let mut channel = channel.with_engine().with_immediate_negotiation();
    let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
    let at = Duration::from_secs(2);
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    recv.read(&mut memory);
    guest_reply(
        &send,
        &mut memory,
        ic::NEGOTIATE_TYPE,
        0,
        &negotiation_reply(),
    );
    step(&mut channel, &mut memory, at, &mut results, &mut signals);
    assert_eq!(channel.stage, 3);
    let later = Duration::from_secs(40);
    channel.renegotiate(later);
    assert_eq!(channel.negotiation_due(), Some(later));
    step(&mut channel, &mut memory, later, &mut results, &mut signals);
    assert_eq!(channel.stage, 1);
    assert_eq!(requests_in(&recv, &mut memory), [ic::NEGOTIATE_TYPE]);
    assert_eq!(
        channel.negotiation_due(),
        Some(later + HOST_NEGOTIATE_RETRY)
    );
}

#[test]
fn without_the_policy_or_under_the_linux_profile_the_negotiation_timing_is_unchanged() {
    for (windows, immediate) in [(true, false), (false, true), (false, false)] {
        let (channel, mut memory, _send, recv) = channel(IcKind::Heartbeat);
        let mut channel = if windows {
            channel.with_profile(IcProfile::WindowsShaped)
        } else {
            channel
        }
        .with_engine();
        if immediate {
            channel = channel.with_immediate_negotiation();
        }
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let opened = Duration::from_secs(1);
        assert_eq!(
            channel.negotiation_due(),
            Some(opened + NEGOTIATE_DELAY + Duration::from_nanos(1))
        );
        step(
            &mut channel,
            &mut memory,
            opened,
            &mut results,
            &mut signals,
        );
        step(
            &mut channel,
            &mut memory,
            opened + NEGOTIATE_DELAY,
            &mut results,
            &mut signals,
        );
        assert_eq!(
            channel.stage, 0,
            "{windows} {immediate}: the 300 ms delay stands"
        );
        let sent = opened + NEGOTIATE_DELAY + Duration::from_nanos(1);
        step(&mut channel, &mut memory, sent, &mut results, &mut signals);
        assert_eq!(channel.stage, 1);
        assert_eq!(requests_in(&recv, &mut memory), [ic::NEGOTIATE_TYPE]);
        assert_eq!(channel.negotiation_due(), None, "never retried");
        let later = sent + HOST_NEGOTIATE_RETRY * 3;
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert!(requests_in(&recv, &mut memory).is_empty());
    }
}
// ---- immediate negotiation: end ----

#[test]
fn a_guest_waiting_for_room_in_its_send_ring_is_signalled_when_a_pass_frees_it() {
    let (mut channel, mut memory, send, _, mut results, mut signals) =
        negotiated(IcKind::Heartbeat, (3, 0));
    let header = send.pages()[0] * 4096;
    assert!(GuestMemory::write(
        &mut memory,
        header + 0x40,
        &1u32.to_le_bytes()
    ));
    // Three pages of data: two 4000-byte packets leave less than the 8000 bytes waited for.
    assert!(GuestMemory::write(
        &mut memory,
        header + 0xc,
        &8000u32.to_le_bytes()
    ));
    for _ in 0..2 {
        assert!(send.write(&mut memory, &[0; 4000]));
    }
    let before = signals.0.len();
    step(
        &mut channel,
        &mut memory,
        Duration::from_secs(9),
        &mut results,
        &mut signals,
    );
    assert_eq!(signals.0[before..], [2]);
    step(
        &mut channel,
        &mut memory,
        Duration::from_secs(10),
        &mut results,
        &mut signals,
    );
    assert_eq!(signals.0.len(), before + 1, "once");
}

#[test]
fn past_the_log_cap_a_refused_negotiation_reply_writes_no_line() {
    let failure = ic::negotiate::failure_reply_payload().to_vec();
    let accepted = negotiation_reply();
    // (kind, profile, under the engine, reply status, reply payload): every reply leaves the channel at stage 1.
    let windows = IcProfile::WindowsShaped;
    let linux = IcProfile::LinuxObserved;
    let cases = [
        (IcKind::Heartbeat, windows, false, 0, failure.clone()),
        (IcKind::Heartbeat, windows, false, 0, vec![1; 4]),
        (
            IcKind::Heartbeat,
            windows,
            false,
            0x8000_4005,
            accepted.clone(),
        ),
        (IcKind::TimeSync, windows, false, 0, accepted.clone()), // no clock source
        (IcKind::Heartbeat, windows, true, 0, failure.clone()),
        (IcKind::Shutdown, linux, false, 0, failure.clone()),
        (IcKind::Kvp, windows, true, 0, failure.clone()),
    ];
    for (kind, profile, engine, status, payload) in cases {
        let (channel, mut memory, send, _) = channel(kind);
        let mut channel = channel.with_profile(profile);
        if engine {
            channel = channel.with_engine();
        }
        let (mut results, mut signals) = (IcResults::default(), Signals(Vec::new()));
        let later = Duration::from_secs(2);
        step(&mut channel, &mut memory, later, &mut results, &mut signals);
        for _ in 0..MAX_LOGGED_PACKETS {
            guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, status, &payload);
            step(&mut channel, &mut memory, later, &mut results, &mut signals);
        }
        guest_reply(&send, &mut memory, ic::NEGOTIATE_TYPE, status, &payload);
        let log = step(&mut channel, &mut memory, later, &mut results, &mut signals);
        assert_eq!(channel.stage, 1, "{kind:?} engine {engine}");
        assert!(log.is_empty(), "{kind:?} engine {engine}: {log:?}");
    }
}
