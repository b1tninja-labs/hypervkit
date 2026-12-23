//! The Windows-shaped profile of `hypervkit_ic::proto` (`IcProfile::WindowsShaped`), one test per mismatch proposed in
//! `docs/ghidra-icsvc-findings.md` section 10, plus the guarantee that the default profile still produces the bytes the
//! Linux observations pin.
//!
//! Every Windows claim here is **confirmed by decompile** of the guest's `icsvc.dll` (the findings section is named in each
//! test), **not observed**: no Windows guest has run against this codec. The small `guest_*` functions below are models of
//! the decompiled guest checks, written from the findings, and exist so a test can ask "would the guest take this".
//! Item 9 of section 10 (per-type instance GUIDs) belongs to the offers module of `hypervkit-monitor` and is not tested here.
#![allow(clippy::doc_markdown, clippy::missing_panics_doc)]

use hypervkit_ic::SystemClock;
use hypervkit_ic::proto::timesync::{
    self, ClockSource, FLAG_PROBE, FLAG_SAMPLE, FLAG_SYNC, FixedClock, TimeSample,
    UNIX_EPOCH_AS_TICKS, WINDOWS_PAYLOAD_SIZE,
};
use hypervkit_ic::proto::{
    HEADER_SIZE, IcError, IcHeader, IcProfile, IcVersion, IcVersions, NEGOTIATE_TYPE, REPLY_FLAGS,
    heartbeat, kvp, negotiate, parse_packet, shutdown,
};

const LINUX: IcProfile = IcProfile::LinuxObserved;
const WIN: IcProfile = IcProfile::WindowsShaped;
const V0: IcVersion = IcVersion::new(0, 0);
const V1: IcVersion = IcVersion::new(1, 0);
const V3: IcVersion = IcVersion::new(3, 0);
const V32: IcVersion = IcVersion::new(3, 2);
const V4: IcVersion = IcVersion::new(4, 0);
const V5: IcVersion = IcVersion::new(5, 0);

// ---------------------------------------------------------------------------------------------------------------
// Models of the guest's checks (findings sections 3 to 6)
// ---------------------------------------------------------------------------------------------------------------

/// Findings section 3: a negotiation request is taken only when both header versions are 0.0.
fn guest_takes_negotiate_header(h: IcHeader) -> bool {
    h.msg_type == NEGOTIATE_TYPE && h.frame == V0 && h.message == V0
}

/// Findings section 3: any other request must carry exactly the negotiated pair, non-zero.
fn guest_takes_versions(h: IcHeader, agreed: IcVersions) -> bool {
    h.frame != V0 && h.frame == agreed.frame && h.message == agreed.message
}

/// Findings section 4: the heartbeat sequence rule. `stored` is the guest's global (0 at start; request + 1 after an
/// answer). A request is taken when it is non-zero and `stored` is 0, or the request is 2, or it is `stored + 1`.
struct GuestHeartbeat {
    stored: u64,
}

impl GuestHeartbeat {
    fn new() -> Self {
        Self { stored: 0 }
    }
    fn takes(&mut self, payload: &[u8]) -> bool {
        if !heartbeat::is_valid_request_for(WIN, payload) {
            return false;
        }
        let req = heartbeat::seq_for(WIN, payload).unwrap();
        if self.stored == 0 || req == 2 || req == self.stored + 1 {
            self.stored = req + 1;
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Default profile: today's bytes (findings are additive)
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn the_default_profile_is_the_linux_observed_one_and_keeps_todays_bytes() {
    assert_eq!(IcProfile::default(), LINUX);
    // Negotiation: frame 1.0 / message 0.0 header, exactly as the first Linux runs sent it.
    assert_eq!(
        timesync::negotiate_packet(1),
        timesync::negotiate_packet_for(LINUX, 1)
    );
    let (h, _) = parse_packet(&timesync::negotiate_packet(1), None).unwrap();
    assert_eq!((h.frame, h.message), (V1, V0));
    // Heartbeat: 40-byte request.
    assert_eq!(
        heartbeat::build_request_for(LINUX, 9),
        heartbeat::build_request(9)
    );
    // Time sync: 22 bytes, flags 1.
    assert_eq!(
        TimeSample::LEGACY.to_payload_for(LINUX).unwrap(),
        TimeSample::LEGACY.to_payload()
    );
    assert_eq!(TimeSample::LEGACY.to_payload().len(), 22);
    // Shutdown: UTF-8, any flags, zero versions.
    let r = shutdown::ShutdownRequest {
        reason_code: 0,
        timeout_seconds: 30,
        flags: 0xffff_ffff,
        message: "héllo".to_owned(),
    };
    assert_eq!(r.to_payload_for(LINUX).unwrap(), r.to_payload().unwrap());
    assert_eq!(
        r.to_packet_for(LINUX, None, 1).unwrap(),
        r.to_packet(1).unwrap()
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 1. Negotiation header versions (findings section 3, item 1)
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn windows_profile_drops_a_negotiate_request_with_a_nonzero_header_version() {
    let linux = timesync::negotiate_packet_for(LINUX, 1);
    let win = timesync::negotiate_packet_for(WIN, 1);
    let (lh, _) = parse_packet(&linux, None).unwrap();
    let (wh, _) = parse_packet(&win, None).unwrap();
    assert!(
        !guest_takes_negotiate_header(lh),
        "frame 1.0 is dropped by the guest"
    );
    assert!(guest_takes_negotiate_header(wh));
    assert_eq!((wh.frame, wh.message), (V0, V0));
    // The shared builder agrees for every list, and `IcHeader::request` already uses zeros.
    let p = negotiate::request_packet(WIN, &[V1, V3], &[V3, V4, V5], 7).unwrap();
    let (h, body) = parse_packet(&p, None).unwrap();
    assert!(guest_takes_negotiate_header(h));
    assert_eq!(h.transaction_id, 7);
    assert_eq!(negotiate::parse(body).unwrap().1, vec![V3, V4, V5]);
    assert!(guest_takes_negotiate_header(IcHeader::request(
        NEGOTIATE_TYPE,
        1,
        1
    )));
}

#[test]
fn windows_time_sync_negotiation_offers_4_0_only_and_a_3_0_offer_would_fail() {
    // Findings section 3: the guest lists 4.0 only; the selection runs over the guest's list.
    assert_eq!(
        timesync::offered_message_versions(WIN),
        &[V4],
        "4.0 only under the Windows profile"
    );
    assert_eq!(
        timesync::offered_message_versions(LINUX),
        &[V3, V4],
        "the Linux offer is unchanged"
    );
    let packet = timesync::negotiate_packet_for(WIN, 1);
    let (_, body) = parse_packet(&packet, None).unwrap();
    assert_eq!(negotiate::parse(body).unwrap().1, vec![V4]);
    // A Windows guest given 3.0 alone finds no common version.
    assert_eq!(negotiate::pick(&[V4], &[V3]), None);
    assert_eq!(negotiate::pick(&[V4], &[V4]), Some(V4));
}

// ---------------------------------------------------------------------------------------------------------------
// 2 and 3. Heartbeat (findings section 4, items 2 and 3)
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn heartbeat_reply_of_16_bytes_is_accepted() {
    let mut reply = vec![0u8; 16];
    reply[..8].copy_from_slice(&6u64.to_le_bytes());
    assert_eq!(heartbeat::seq_for(WIN, &reply), Ok(6));
    assert!(heartbeat::is_valid_reply_for(WIN, 5, &reply));
    assert!(!heartbeat::is_valid_reply_for(WIN, 6, &reply));
    // The Linux profile still pins 40: a 16-byte payload is a SizeMismatch there, and `is_valid_reply` (Linux) is false.
    assert_eq!(
        heartbeat::seq_for(LINUX, &reply),
        Err(IcError::SizeMismatch)
    );
    assert!(!heartbeat::is_valid_reply(5, &reply));
    // Fifteen bytes are not a reply.
    assert_eq!(
        heartbeat::seq_for(WIN, &reply[..15]),
        Err(IcError::Truncated)
    );
    assert_eq!(heartbeat::seq_for(WIN, &[]), Err(IcError::Truncated));
}

#[test]
fn heartbeat_reply_of_40_bytes_is_read_but_the_host_buffer_refuses_it() {
    let reply = heartbeat::build_request(10);
    assert_eq!(heartbeat::seq_for(WIN, &reply), Ok(10));
    // The host's reply buffer is 16 bytes: a longer reply fails the transaction (0x8007006f), so it is not a valid reply
    // under the Windows profile even with the right sequence; the Linux profile is unchanged.
    assert!(!heartbeat::is_valid_reply_for(WIN, 9, &reply));
    assert!(heartbeat::is_valid_reply_for(LINUX, 9, &reply));
    assert_eq!(heartbeat::seq_for(LINUX, &reply), Ok(10));
    // Any length from 16 to the packet limit reads the first 8 bytes only.
    for n in [16, 17, 39, 41, 1000, hypervkit_ic::proto::MAX_PAYLOAD] {
        let mut p = vec![0xeeu8; n];
        p[..8].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(heartbeat::seq_for(WIN, &p), Ok(3), "len {n}");
    }
    assert_eq!(
        heartbeat::seq_for(WIN, &vec![0; hypervkit_ic::proto::MAX_PAYLOAD + 1]),
        Err(IcError::TooLong)
    );
}

#[test]
fn heartbeat_request_payload_may_be_16_or_40() {
    let w = heartbeat::build_request_for(WIN, 1);
    assert_eq!(w.len(), 16, "the Windows profile sends 16 bytes");
    assert_eq!(heartbeat::build_request_for(LINUX, 1).len(), 40);
    // The guest's validator takes both (>= 16), refuses 15, refuses seq 0, and refuses an application state above 3.
    assert!(heartbeat::is_valid_request_for(WIN, &w));
    assert!(heartbeat::is_valid_request_for(
        WIN,
        &heartbeat::build_request(1)
    ));
    assert!(!heartbeat::is_valid_request_for(WIN, &w[..15]));
    assert!(!heartbeat::is_valid_request_for(
        WIN,
        &heartbeat::build_request_for(WIN, 0)
    ));
    for state in 0..=3u32 {
        let mut p = w.clone();
        p[8..12].copy_from_slice(&state.to_le_bytes());
        assert!(heartbeat::is_valid_request_for(WIN, &p), "state {state}");
        assert_eq!(heartbeat::app_state(&p), Ok(state));
    }
    for state in [4u32, 5, 0x100, u32::MAX] {
        let mut p = w.clone();
        p[8..12].copy_from_slice(&state.to_le_bytes());
        assert!(!heartbeat::is_valid_request_for(WIN, &p), "state {state}");
    }
    // The four reserved bytes at +0xc are not constrained.
    let mut p = w;
    p[12..16].fill(0xff);
    assert!(heartbeat::is_valid_request_for(WIN, &p));
}

#[test]
fn heartbeat_sequence_steps_by_two_like_the_host_and_never_sends_zero() {
    // Windows profile: the host's 2, 4, 6, ... is taken by the guest model for a long run.
    let mut guest = GuestHeartbeat::new();
    let mut last = None;
    for i in 0..2000u64 {
        let s = heartbeat::next_seq(WIN, last);
        assert_ne!(s, 0, "request {i}");
        assert_eq!(s, 2 * i + 2);
        assert!(
            guest.takes(&heartbeat::build_request_for(WIN, s)),
            "request {i} (seq {s}) dropped"
        );
        last = Some(s);
    }
    // A +1 step is dropped silently from the third request: 1 and 2 are taken, 3 is not (the guest keeps 3 and then
    // wants 2 or 4; a refused request does not move it).
    let mut guest = GuestHeartbeat::new();
    let taken: Vec<bool> = (1..=3u64)
        .map(|s| guest.takes(&heartbeat::build_request_for(WIN, s)))
        .collect();
    assert_eq!(taken, [true, true, false]);
    // Zero is never valid, at the start or later; and the step never lands on zero at the wrap.
    assert!(!GuestHeartbeat::new().takes(&heartbeat::build_request_for(WIN, 0)));
    assert_eq!(heartbeat::next_seq(WIN, Some(u64::MAX - 1)), 2);
    assert_eq!(heartbeat::next_seq(WIN, Some(u64::MAX)), 1);
    // The Linux profile keeps counting by one.
    assert_eq!(heartbeat::next_seq(LINUX, None), 1);
    assert_eq!(heartbeat::next_seq(LINUX, Some(1)), 2);
}

// ---------------------------------------------------------------------------------------------------------------
// 4. Time sync (findings section 5, item 4 and 5)
// ---------------------------------------------------------------------------------------------------------------

fn clock() -> FixedClock {
    FixedClock {
        host_utc: 133_500_000_000_000_000,
        reference_time: 5_000,
    }
}

#[test]
fn timesync_sample_is_24_bytes_with_five_reserved() {
    let s = timesync::build_windows_sample(&clock(), FLAG_SAMPLE, false).unwrap();
    let p = s.to_payload_for(WIN).unwrap();
    assert_eq!(p.len(), WINDOWS_PAYLOAD_SIZE);
    assert_eq!(p.len(), 24);
    assert_eq!(&p[..8], &133_500_000_000_000_000u64.to_le_bytes());
    assert_eq!(&p[8..16], &5_000u64.to_le_bytes());
    assert_eq!((p[16], p[17], p[18]), (FLAG_SAMPLE, 0, 1));
    assert!(
        p[19..].iter().all(|&b| b == 0),
        "five reserved bytes at +0x13"
    );
    assert_eq!(p[19..].len(), 5);
    // The first 22 bytes are the Linux sample's.
    assert_eq!(&p[..22], &s.to_payload()[..]);
    // The whole packet carries the negotiated 3.0 / 4.0 and the size 24.
    let versions = IcVersions {
        frame: V3,
        message: V4,
    };
    let packet = s.to_packet_for(WIN, &versions, 3).unwrap();
    let (h, body) = parse_packet(&packet, None).unwrap();
    assert_eq!(
        (h.msg_type, h.payload_size, h.frame, h.message),
        (4, 24, V3, V4)
    );
    assert!(guest_takes_versions(h, versions));
    assert_eq!(body, p.as_slice());
    // Zero versions and a message major below 4 are not sent (the guest ignores them without a reply).
    for bad in [
        IcVersions {
            frame: V0,
            message: V4,
        },
        IcVersions {
            frame: V3,
            message: V3,
        },
    ] {
        assert_eq!(s.to_packet_for(WIN, &bad, 3), Err(IcError::VersionMismatch));
    }
}

#[test]
fn timesync_flags_other_than_1_or_2_are_not_sent() {
    for flags in 0..=255u8 {
        let s = TimeSample::from_clock(&clock(), flags);
        let built = s.to_payload_for(WIN);
        if flags == FLAG_SYNC || flags == FLAG_SAMPLE {
            assert!(built.is_ok(), "flags {flags}");
        } else {
            assert_eq!(built, Err(IcError::Invalid), "flags {flags}");
            assert_eq!(
                timesync::build_windows_sample(&clock(), flags, true),
                Err(IcError::Invalid)
            );
        }
    }
    assert!(TimeSample::from_clock(&clock(), FLAG_PROBE).flags_refused_by_windows());
    // The Linux profile still writes whatever flags it is given (today's behaviour).
    assert!(
        TimeSample::from_clock(&clock(), FLAG_PROBE)
            .to_payload_for(LINUX)
            .is_ok()
    );
}

#[test]
fn timesync_reply_of_24_bytes_parses() {
    let s = timesync::build_windows_sample(&clock(), FLAG_SAMPLE, false).unwrap();
    let echo = s.to_payload_for(WIN).unwrap();
    assert_eq!(TimeSample::from_payload_for(WIN, &echo), Ok(s));
    // The Linux parser refuses 24 bytes (that is the mismatch), the Windows one reads them.
    assert_eq!(
        TimeSample::from_payload_for(LINUX, &echo),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(TimeSample::from_payload(&echo), Err(IcError::SizeMismatch));
    // Reserved bytes are not examined by the guest, so they are not refused here.
    let mut loud = echo.clone();
    loud[19..].fill(0xff);
    assert_eq!(TimeSample::from_payload_for(WIN, &loud), Ok(s));
    // Wrong lengths and a flag the guest would not have echoed.
    assert_eq!(
        TimeSample::from_payload_for(WIN, &echo[..23]),
        Err(IcError::Truncated)
    );
    let mut long = echo.clone();
    long.push(0);
    assert_eq!(
        TimeSample::from_payload_for(WIN, &long),
        Err(IcError::SizeMismatch)
    );
    assert_eq!(
        TimeSample::from_payload_for(WIN, &vec![0; hypervkit_ic::proto::MAX_PAYLOAD + 1]),
        Err(IcError::TooLong)
    );
    let mut zero = echo;
    zero[16] = 0;
    assert_eq!(
        TimeSample::from_payload_for(WIN, &zero),
        Err(IcError::Invalid)
    );
}

#[test]
fn timesync_reference_time_is_below_the_guest_reference_time() {
    // The guest drops a sample whose reference time is not strictly below its own counter.
    let guest_now = 10_000u64;
    let s = timesync::build_windows_sample(&clock(), FLAG_SAMPLE, false).unwrap();
    assert!(s.reference_time_is_below(guest_now));
    assert!(!s.reference_time_is_below(5_000), "equal is refused");
    assert!(!s.reference_time_is_below(4_999));
    // A `SystemClock` counts from its creation, which is after the partition's creation, so it stays below a guest
    // counter that started earlier: model the guest as a counter that began one second before the clock.
    let c = SystemClock::new();
    let guest_counter_at_clock_start = 10_000_000u64;
    let sample = TimeSample::from_clock(&c, FLAG_SAMPLE);
    assert!(
        sample.reference_time_is_below(guest_counter_at_clock_start + sample.reference_time + 1)
    );
    // `FixedClock::LEGACY` reads 0, below any positive guest counter, but it is a constant: the Windows sample builder
    // takes a clock the caller names and there is no default, so the constant is never reached by omission.
    assert_eq!(FixedClock::LEGACY.reference_time(), 0);
    assert_eq!(
        timesync::build_windows_sample(&FixedClock::LEGACY, FLAG_SAMPLE, false)
            .unwrap()
            .parent_time,
        timesync::LEGACY_PARENT_TIME,
        "a caller that names the legacy clock gets the legacy time, and only by naming it"
    );
}

#[test]
fn timesync_flag_1_is_not_sent_without_the_owners_word() {
    // Flag 1 makes the guest step its clock with SetSystemTime (owner question W15).
    assert_eq!(
        timesync::build_windows_sample(&clock(), FLAG_SYNC, false),
        Err(IcError::Invalid)
    );
    let s = timesync::build_windows_sample(&clock(), FLAG_SYNC, true).unwrap();
    assert_eq!(s.flags, FLAG_SYNC);
    // The default (and the only flag that is allowed without the word) is 2, a sample.
    let s = timesync::build_windows_sample(&clock(), FLAG_SAMPLE, false).unwrap();
    assert_eq!(s.flags, FLAG_SAMPLE);
}

#[test]
fn the_system_clock_epoch_is_1601_as_the_guest_reads_it() {
    // Findings section 5 / item 5: the guest feeds `parent + elapsed` to FileTimeToSystemTime.
    assert_eq!(UNIX_EPOCH_AS_TICKS, 11_644_473_600 * 10_000_000);
    assert!(SystemClock::new().host_utc() > 132_000_000_000_000_000);
}

// ---------------------------------------------------------------------------------------------------------------
// 6. Shutdown (findings section 6, item 6)
// ---------------------------------------------------------------------------------------------------------------

fn shutdown_request(flags: u32, message: &str) -> shutdown::ShutdownRequest {
    shutdown::ShutdownRequest {
        reason_code: 0x0004_0001,
        timeout_seconds: 30,
        flags,
        message: message.to_owned(),
    }
}

#[test]
fn shutdown_message_is_utf16le_for_the_windows_profile() {
    let r = shutdown_request(0, "Shut down é€😀");
    let p = r.to_payload_for(WIN).unwrap();
    assert_eq!(p.len(), shutdown::PAYLOAD_SIZE);
    assert_eq!(p.len(), 0x80c);
    assert_eq!(
        &p[0..4],
        &0x0004_0001u32.to_le_bytes(),
        "reason is dwReason"
    );
    assert_eq!(&p[4..8], &30u32.to_le_bytes());
    let units: Vec<u16> = "Shut down é€😀".encode_utf16().collect();
    for (i, u) in units.iter().enumerate() {
        assert_eq!(&p[12 + 2 * i..14 + 2 * i], &u.to_le_bytes(), "unit {i}");
    }
    assert_eq!(&p[12 + 2 * units.len()..14 + 2 * units.len()], &[0, 0]);
    // It is not the UTF-8 bytes (which a Windows guest would read two at a time as wide characters).
    assert_ne!(p, r.to_payload().unwrap());
    // Round trip through the Windows reader; the UTF-8 reader sees a different (here: unterminated or short) string.
    assert_eq!(
        shutdown::ShutdownRequest::from_payload_for(WIN, &p),
        Ok(r.clone())
    );
    assert_ne!(
        shutdown::ShutdownRequest::from_payload_for(LINUX, &p).map(|x| x.message),
        Ok(r.message)
    );
    // Bound: 1023 units and the terminator fit, 1024 do not.
    assert!(
        shutdown_request(0, &"a".repeat(1023))
            .to_payload_for(WIN)
            .is_ok()
    );
    assert_eq!(
        shutdown_request(0, &"a".repeat(1024)).to_payload_for(WIN),
        Err(IcError::TooLong)
    );
    // A surrogate pair counts as two units.
    assert_eq!(
        shutdown_request(0, &"😀".repeat(512)).to_payload_for(WIN),
        Err(IcError::TooLong)
    );
    assert!(
        shutdown_request(0, &"😀".repeat(511))
            .to_payload_for(WIN)
            .is_ok()
    );
    // No terminator and a lone surrogate are Invalid on the way back.
    let mut bad = p.clone();
    bad[12..].fill(b'x');
    assert_eq!(
        shutdown::ShutdownRequest::from_payload_for(WIN, &bad),
        Err(IcError::Invalid)
    );
    let mut lone = p;
    lone[12..14].copy_from_slice(&0xd800u16.to_le_bytes());
    assert_eq!(
        shutdown::ShutdownRequest::from_payload_for(WIN, &lone),
        Err(IcError::Invalid)
    );
}

#[test]
fn shutdown_flags_restart_and_hibernate_are_named_and_pass_through_the_windows_profile() {
    assert_eq!(shutdown::FLAG_FORCE, 1);
    assert_eq!(shutdown::FLAG_RESTART, 2);
    assert_eq!(shutdown::FLAG_HIBERNATE, 4);
    for flags in 0..6u32 {
        let r = shutdown_request(flags, "x");
        let back =
            shutdown::ShutdownRequest::from_payload_for(WIN, &r.to_payload_for(WIN).unwrap())
                .unwrap();
        assert_eq!(back.flags, flags);
        assert_eq!(back.is_forced(), flags & 1 != 0);
        assert_eq!(back.is_restart(), flags & 2 != 0);
        assert_eq!(back.is_hibernate(), flags & 4 != 0);
    }
}

#[test]
fn shutdown_request_with_flags_6_or_more_is_not_built() {
    for flags in [6u32, 7, 8, 0x100, u32::MAX] {
        let r = shutdown_request(flags, "x");
        assert_eq!(
            r.to_payload_for(WIN),
            Err(IcError::Invalid),
            "flags {flags}"
        );
        assert_eq!(
            r.to_packet_for(
                WIN,
                Some(&IcVersions {
                    frame: V3,
                    message: V32
                }),
                1
            ),
            Err(IcError::Invalid)
        );
        // A payload that carries such flags is not read by the Windows reader either.
        let mut p = shutdown_request(0, "x").to_payload_for(WIN).unwrap();
        p[8..12].copy_from_slice(&flags.to_le_bytes());
        assert_eq!(
            shutdown::ShutdownRequest::from_payload_for(WIN, &p),
            Err(IcError::Invalid)
        );
        // The Linux profile passes them through (today's behaviour, pinned by the conformance suite).
        assert!(r.to_payload_for(LINUX).is_ok());
    }
}

#[test]
fn shutdown_reply_with_no_payload_is_accepted_and_status_is_read() {
    let request = shutdown_request(2, "x")
        .to_packet_for(
            WIN,
            Some(&IcVersions {
                frame: V3,
                message: V32,
            }),
            9,
        )
        .unwrap();
    for (status, accepted) in [(0u32, true), (0x8007_0032, false), (0x8007_0005, false)] {
        let reply = shutdown::ShutdownReply { status }
            .to_packet_for(WIN, &request)
            .unwrap();
        assert_eq!(reply.len(), HEADER_SIZE, "no payload");
        let (h, r) = shutdown::ShutdownReply::from_packet(&reply).unwrap();
        assert_eq!(
            (h.payload_size, h.status, h.flags, h.transaction_id),
            (0, status, REPLY_FLAGS, 9)
        );
        assert_eq!(r.is_accepted(), accepted);
        assert_eq!((h.frame, h.message), (V3, V32), "the negotiated pair");
    }
    // The Linux profile's reply still echoes the 2060 bytes.
    let echo = shutdown::ShutdownReply::accepted()
        .to_packet_for(LINUX, &request)
        .unwrap();
    assert_eq!(echo.len(), HEADER_SIZE + shutdown::PAYLOAD_SIZE);
    // A reply as a request, and another message type, are refused.
    assert_eq!(
        shutdown::ShutdownReply::accepted().to_packet_for(WIN, &echo),
        Err(IcError::Invalid)
    );
}

#[test]
fn shutdown_packet_carries_the_negotiated_versions() {
    let agreed = IcVersions {
        frame: V3,
        message: V32,
    };
    let r = shutdown_request(1, "bye");
    let packet = r.to_packet_for(WIN, Some(&agreed), 4).unwrap();
    let (h, _) = parse_packet(&packet, Some(&agreed)).unwrap();
    assert_eq!((h.frame, h.message), (V3, V32));
    assert!(guest_takes_versions(h, agreed));
    // Without versions the Windows profile does not build a request the guest would drop.
    assert_eq!(r.to_packet_for(WIN, None, 4), Err(IcError::VersionMismatch));
    // The standalone `to_packet` (Linux-observed) still carries zeros, and the guest model refuses those.
    let zero = r.to_packet(4).unwrap();
    let (zh, _) = parse_packet(&zero, None).unwrap();
    assert_eq!((zh.frame, zh.message), (V0, V0));
    assert!(!guest_takes_versions(zh, agreed));
}

// ---------------------------------------------------------------------------------------------------------------
// 7. KVP (findings section 7, item 7)
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn kvp_get_is_not_sent_to_a_windows_profile() {
    let key = kvp::utf16z("k");
    assert!(kvp::build_get_for(LINUX, 0, &key).is_ok());
    assert_eq!(kvp::build_get_for(WIN, 0, &key), Err(IcError::Invalid));
    assert!(!kvp::Operation::Get.is_answered_by(WIN));
    for op in [
        kvp::Operation::Set,
        kvp::Operation::Delete,
        kvp::Operation::Enumerate,
    ] {
        assert!(op.is_answered_by(WIN) && op.is_answered_by(LINUX));
    }
    assert!(!kvp::Operation::Other(9).is_answered_by(WIN));
    assert!(!kvp::Operation::Other(9).is_answered_by(LINUX));
    // Every other host builder still yields an operation the Windows guest answers.
    for p in [
        kvp::build_enumerate(0, 0).unwrap(),
        kvp::build_set(0, kvp::TYPE_STRING, &key, &kvp::utf16z("v")).unwrap(),
        kvp::build_delete(0, &key).unwrap(),
    ] {
        let (op, _) = kvp::read_request_header(&p).unwrap();
        assert!(op.is_answered_by(WIN), "{op:?}");
    }
}

#[test]
fn kvp_set_with_value_over_0x800_is_refused_by_the_codec() {
    let key = kvp::utf16z("k");
    assert!(kvp::build_set(0, kvp::TYPE_STRING, &key, &kvp::utf16z(&"v".repeat(0x3ff))).is_ok());
    assert_eq!(
        kvp::build_set(0, kvp::TYPE_STRING, &key, &vec![b'v'; 0x802]),
        Err(IcError::Invalid)
    );
    assert_eq!(kvp::VALUE_BYTES, 0x800);
    assert_eq!(
        kvp::POOL_COUNT,
        4,
        "pools 0 to 3; the guest refuses 4 and above"
    );
    assert_eq!(kvp::build_enumerate(4, 0), Err(IcError::Invalid));
}

#[test]
fn a_windows_kvp_offer_without_5_0_is_a_failed_negotiation_and_5_0_is_chosen_otherwise() {
    // Findings section 3: the guest lists 5.0 only (exact equality), selection runs over the guest's list.
    let guest = [V5];
    assert_eq!(negotiate::pick(&guest, &[V3, V4, V5]), Some(V5));
    assert_eq!(negotiate::pick(&guest, &[V3, V4]), None);
    // The frame list 1.0, 3.0: hvmkit's host list picks 3.0.
    assert_eq!(
        negotiate::pick(&[V1, V3], &negotiate::HOST_FRAME_VERSIONS),
        Some(V3)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// 8. Negotiation reply (findings section 3, items 7 and 8)
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn negotiate_reply_with_zero_counts_means_no_common_version() {
    assert_eq!(
        negotiate::parse_reply(&negotiate::failure_reply_payload()),
        Err(IcError::NoCommonVersion)
    );
    assert_eq!(negotiate::failure_reply_payload().len(), 8);
    // The request parser still treats zero counts as Invalid: a host does not send them.
    assert_eq!(
        negotiate::parse(&negotiate::failure_reply_payload()),
        Err(IcError::Invalid)
    );
    // Only both counts zero in exactly 8 bytes is the refusal.
    let mut one = vec![0u8; 12];
    one[2] = 1;
    assert_eq!(negotiate::parse_reply(&one), Err(IcError::Invalid));
    one = vec![0u8; 12];
    one[0] = 1;
    assert_eq!(negotiate::parse_reply(&one), Err(IcError::Invalid));
    assert_eq!(
        negotiate::parse_reply(&[0u8; 12]),
        Err(IcError::Invalid),
        "zero counts with extra bytes is malformed"
    );
    assert_eq!(negotiate::parse_reply(&[0u8; 7]), Err(IcError::Truncated));
    // A success reply is the 16-byte one.
    let ok = negotiate::build(&[V3], &[V5]).unwrap();
    assert_eq!(ok.len(), 16);
    assert_eq!(negotiate::parse_reply(&ok), negotiate::parse(&ok));
}

#[test]
fn negotiate_failure_reply_is_reported_as_no_common_version() {
    let failure = negotiate::failure_reply_payload();
    for profile in [LINUX, WIN] {
        assert_eq!(
            timesync::parse_negotiate_reply_for(profile, &failure),
            Err(IcError::NoCommonVersion),
            "{profile:?}"
        );
    }
    // The success reply names the pair; under Windows a reply naming 3.0 (not offered) is a VersionMismatch.
    let ok = negotiate::build(&[V3], &[V4]).unwrap();
    assert_eq!(
        timesync::parse_negotiate_reply_for(WIN, &ok),
        Ok(IcVersions {
            frame: V3,
            message: V4
        })
    );
    let three = negotiate::build(&[V3], &[V3]).unwrap();
    assert_eq!(
        timesync::parse_negotiate_reply_for(LINUX, &three),
        Ok(IcVersions {
            frame: V3,
            message: V3
        })
    );
    assert_eq!(
        timesync::parse_negotiate_reply_for(WIN, &three),
        Err(IcError::VersionMismatch)
    );
}

#[test]
fn message_size_limits_agree_with_the_guest() {
    // Item 10: 0x33ec payload, 0x3400 packet, header 0x14.
    assert_eq!(hypervkit_ic::proto::MAX_PAYLOAD, 0x33ec);
    assert_eq!(hypervkit_ic::proto::MAX_PACKET, 0x3400);
    assert_eq!(HEADER_SIZE, 0x14);
    assert_eq!(
        hypervkit_ic::proto::MAX_PAYLOAD + HEADER_SIZE,
        hypervkit_ic::proto::MAX_PACKET
    );
}
