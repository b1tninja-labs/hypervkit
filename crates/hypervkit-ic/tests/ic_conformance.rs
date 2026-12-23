//! IC conformance suite (rung R2 of `docs/windows-guest-services-plan.md`): the integration-component codecs of
//! `hypervkit_ic::proto` (framing and header, version negotiation, heartbeat, shutdown, KVP) against two profiles of a
//! guest, held as data tables so a new profile row is one line.
//!
//! - **`Profile::Linux`**: byte sequences replayed from `docs/vmbus-observed.md` (a real Linux 6.6.87.2 `hv_utils`
//!   guest, 2026-12-18 and 2026-12-19). Each row's `cite` names the section. Where the document records only part of a
//!   message (the heartbeat header but not its payload, the shutdown reply's first eight payload bytes), the rest is
//!   synthesised and the row says so.
//! - **`Profile::WindowsAssumed`**: the plan's assumptions. Nothing here was observed from a Windows guest. Each row's
//!   `cite` starts with the unconfirmed-item number (`U2`, `U5`, `U7`, `U8`, ...) of the plan's section 9. A failing
//!   Windows row panics with that tag, so a codec change that breaks an assumption names the U number that has to be
//!   revisited, rather than quietly changing what a Windows guest is believed to do.
//!
//! The pipe header (flags 1, u32 size) lives in the transport, not in `hypervkit_ic::proto`; the framing tests here pin
//! its layout from the observed document and check that the IC codec refuses a packet that still carries it.
//! `timesync` is covered only through the Windows-shaped sample (`Codec::TimesyncWindows`); the Linux sample has its own
//! hardening and fuzz files.
//!
//! The Windows rows follow `docs/ghidra-icsvc-findings.md`, a read of the guest's `icsvc.dll`: **confirmed by decompile**,
//! not observed. No Windows guest has run against this codec. A row changed from its earlier assumption names the findings
//! section that justifies the change.
//!
//! No third-party dependencies, fixed seeds, bounded iteration counts.
#![allow(clippy::cast_possible_truncation, clippy::doc_markdown)]
#![allow(
    clippy::too_many_lines,
    clippy::vec_init_then_push,
    clippy::assert_is_empty
)]

use hypervkit_ic::proto::IcProfile;
use hypervkit_ic::proto::{
    self as ic, HEADER_SIZE, IcError, IcHeader, IcVersion, IcVersions, MAX_PACKET, MAX_PAYLOAD,
    REPLY_FLAGS, REQUEST_FLAGS, heartbeat, kvp, negotiate, shutdown, timesync,
};
use hypervkit_ic::{KvpStore, MAX_ITEMS_PER_POOL};

// ---------------------------------------------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    Linux,
    WindowsAssumed,
}

/// How a row's bytes came to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tier {
    /// Bytes recorded from a real guest (possibly with a synthesised remainder, said in the cite).
    Replayed,
    /// Built from a layout read in the host binary or recorded for the host side.
    Derived,
    /// A guess about Windows, tagged with its U number.
    Assumed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Codec {
    Heartbeat,
    /// The heartbeat reply read under `IcProfile::WindowsShaped` (16 bytes or more).
    HeartbeatWindows,
    Negotiate,
    /// A negotiation reply, where two zero counts are "no common version".
    NegotiateReply,
    /// A time-sync sample or echo read under `IcProfile::WindowsShaped` (24 bytes, flags 1 or 2).
    TimesyncWindows,
    Shutdown,
    /// Only the operation and pool at the front of a KVP payload.
    KvpHeader,
    /// A KVP reply read as an enumerate answer.
    KvpEnumerate,
}

struct Row {
    profile: Profile,
    id: &'static str,
    cite: &'static str,
    tier: Tier,
    codec: Codec,
    bytes: Vec<u8>,
    expect: Result<String, IcError>,
}

impl Row {
    fn label(&self) -> String {
        format!(
            "{:?}/{} [{}] ({:?})",
            self.profile, self.id, self.cite, self.tier
        )
    }
}

type Ctx = (Profile, &'static str, &'static str, Tier, Codec);

fn ok(c: Ctx, bytes: Vec<u8>, detail: &str) -> Row {
    Row {
        profile: c.0,
        id: c.1,
        cite: c.2,
        tier: c.3,
        codec: c.4,
        bytes,
        expect: Ok(detail.to_owned()),
    }
}

fn err(c: Ctx, bytes: Vec<u8>, e: IcError) -> Row {
    Row {
        profile: c.0,
        id: c.1,
        cite: c.2,
        tier: c.3,
        codec: c.4,
        bytes,
        expect: Err(e),
    }
}

const V1: IcVersion = IcVersion::new(1, 0);
const V3: IcVersion = IcVersion::new(3, 0);
const V31: IcVersion = IcVersion::new(3, 1);
const V32: IcVersion = IcVersion::new(3, 2);
const V4: IcVersion = IcVersion::new(4, 0);
const V5: IcVersion = IcVersion::new(5, 0);
const V0: IcVersion = IcVersion::new(0, 0);

/// A reply packet: reply flags, the given versions, type, status and transaction id.
fn reply(
    frame: IcVersion,
    msg_type: u16,
    message: IcVersion,
    status: u32,
    tid: u8,
    payload: &[u8],
) -> Vec<u8> {
    let h = IcHeader {
        frame,
        msg_type,
        message,
        payload_size: payload.len() as u16,
        status,
        transaction_id: tid,
        flags: REPLY_FLAGS,
        reserved: 0,
    };
    ic::write_packet(&h, payload).unwrap()
}

fn vers(v: &[IcVersion]) -> String {
    let parts: Vec<String> = v
        .iter()
        .map(|v| format!("{}.{}", v.major, v.minor))
        .collect();
    format!("[{}]", parts.join(","))
}

fn from_utf16z(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Runs one codec over one packet and renders what it saw, or the typed error it gave.
fn decode(codec: Codec, packet: &[u8]) -> Result<String, IcError> {
    let (h, payload) = ic::parse_packet(packet, None)?;
    let head = format!(
        "type={} status={:#x} reply={} tid={}",
        h.msg_type,
        h.status,
        h.is_reply(),
        h.transaction_id
    );
    let detail = match codec {
        Codec::Heartbeat => format!("seq={}", heartbeat::seq(payload)?),
        Codec::HeartbeatWindows => format!(
            "seq={}",
            heartbeat::seq_for(IcProfile::WindowsShaped, payload)?
        ),
        Codec::NegotiateReply => {
            let (f, m) = negotiate::parse_reply(payload)?;
            format!("frames={} msgs={}", vers(&f), vers(&m))
        }
        Codec::TimesyncWindows => {
            let t = timesync::TimeSample::from_payload_for(IcProfile::WindowsShaped, payload)?;
            format!(
                "parent={} ref={} flags={}",
                t.parent_time, t.reference_time, t.flags
            )
        }
        Codec::Negotiate => {
            let (f, m) = negotiate::parse(payload)?;
            format!("frames={} msgs={}", vers(&f), vers(&m))
        }
        Codec::Shutdown => {
            let (_, r) = shutdown::ShutdownReply::from_packet(packet)?;
            if r.is_accepted() {
                "accepted"
            } else {
                "refused"
            }
            .to_owned()
        }
        Codec::KvpHeader => {
            let (op, pool) = kvp::read_request_header(payload)?;
            format!("op={op:?} pool={pool}")
        }
        Codec::KvpEnumerate => match h.status {
            kvp::STATUS_NO_MORE_ITEMS => "end".to_owned(),
            kvp::STATUS_OK => {
                let r = kvp::parse_enumerate_reply(payload)?;
                format!(
                    "index={} vtype={} key={} vlen={}",
                    r.index,
                    r.value_type,
                    from_utf16z(&r.key),
                    r.value.len()
                )
            }
            _ => "failed".to_owned(),
        },
    };
    Ok(format!("{head} {detail}"))
}

fn zeros_with(len: usize, at: &[(usize, u8)]) -> Vec<u8> {
    let mut p = vec![0u8; len];
    for &(i, b) in at {
        p[i] = b;
    }
    p
}

fn enumerate_reply_payload(index: u32, vtype: u32, key: &str, value: &[u8]) -> Vec<u8> {
    kvp::build_enumerate_reply(index, vtype, &kvp::utf16z(key), value).unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// The profile tables. A new row is one call.
// ---------------------------------------------------------------------------------------------------------------

/// `docs/vmbus-observed.md`: the Linux guest, replayed. First 0x14 bytes of the heartbeat reply, recorded 2026-12-18
/// (quoted in `ic/mod.rs`, "Check against a real guest"; the pipe-header bullet of "Rings and packets" is the framing).
const LINUX_HEARTBEAT_REPLY_HEADER: [u8; 20] = [
    3, 0, 0, 0, 1, 0, 3, 0, 0, 0, 0x28, 0, 0, 0, 0, 0, 1, 5, 0, 0,
];

fn linux_rows() -> Vec<Row> {
    use Codec::*;
    use Profile::Linux as L;
    use Tier::Replayed as R;
    let mut rows = Vec::new();

    // Heartbeat: header recorded, payload (u64 sequence, 32 bytes uninterpreted) synthesised with the guest's +1.
    let mut hb = LINUX_HEARTBEAT_REPLY_HEADER.to_vec();
    hb.extend_from_slice(&heartbeat::build_request(9));
    rows.push(ok(
        (L, "heartbeat_reply_0x28", "vmbus-observed.md 'Rings and packets' pipe-header bullet + ic/mod.rs recorded header; payload synthesised", R, Heartbeat),
        hb,
        "type=1 status=0x0 reply=true tid=1 seq=9",
    ));

    // Shutdown negotiation reply: one frame and one message version ('Shutdown negotiation'). Header versions not recorded.
    rows.push(ok(
        (L, "shutdown_negotiation_reply", "vmbus-observed.md 'Shutdown negotiation' (frame 3.0, message 3.2); header versions synthesised as zero", R, Negotiate),
        reply(V0, 0, V0, 0, 1, &negotiate::build(&[V3], &[V32]).unwrap()),
        "type=0 status=0x0 reply=true tid=1 frames=[3.0] msgs=[3.2]",
    ));

    // Shutdown reply: status 0, flags 5, payload 2060 starting 00 00 00 00 1e 00 00 00 ('Shutdown request').
    rows.push(ok(
        (L, "shutdown_reply_status0", "vmbus-observed.md 'Shutdown request' (status 0, flags 5, size 2060, payload starts 00 00 00 00 1e 00 00 00); header versions frame 3.0 / message 3.2 inferred from the console line", R, Shutdown),
        reply(V3, 3, V32, 0, 1, &zeros_with(shutdown::PAYLOAD_SIZE, &[(4, 0x1e)])),
        "type=3 status=0x0 reply=true tid=1 accepted",
    ));

    // KVP negotiation reply once a daemon registered: frame 3.0, message 4.0, status 0.
    rows.push(ok(
        (L, "kvp_negotiation_reply_4_0", "vmbus-observed.md 'KVP negotiation once a userspace daemon registers' (status 0, frame 3.0, message 4.0)", R, Negotiate),
        reply(V0, 0, V0, 0, 1, &negotiate::build(&[V3], &[V4]).unwrap()),
        "type=0 status=0x0 reply=true tid=1 frames=[3.0] msgs=[4.0]",
    ));

    // KVP failure reply from the driver for an unanswered request: status 0x80004005, type 2, payload 2580, byte 0 = 3.
    let fail = reply(
        V3,
        2,
        V4,
        0x8000_4005,
        1,
        &zeros_with(kvp::PAYLOAD_SIZE, &[(0, 3)]),
    );
    rows.push(ok(
        (L, "kvp_failure_reply_header", "vmbus-observed.md 'KVP negotiation once a userspace daemon registers' (status 0x80004005, type 2, payload 2580, first byte 3, rest of first 16 zero)", R, KvpHeader),
        fail.clone(),
        "type=2 status=0x80004005 reply=true tid=1 op=Enumerate pool=0",
    ));
    rows.push(ok(
        (
            L,
            "kvp_failure_reply_is_failed_not_parsed",
            "vmbus-observed.md, same section: the failure status ends the exchange; the payload is not an item",
            R,
            KvpEnumerate,
        ),
        fail,
        "type=2 status=0x80004005 reply=true tid=1 failed",
    ));
    rows
}

fn windows_rows() -> Vec<Row> {
    use Codec::*;
    use Profile::WindowsAssumed as W;
    use Tier::{Assumed as A, Derived as D};
    let mut rows = Vec::new();

    // U2 (findings section 4, confirmed by decompile): the guest replies 16 bytes and accepts a request of 16 or more.
    rows.push(ok(
        (
            W,
            "heartbeat_reply_40",
            "U2: a Windows guest answers a 40-byte heartbeat like Linux (the Linux-profile codec)",
            A,
            Heartbeat,
        ),
        reply(V3, 1, V3, 0, 1, &heartbeat::build_request(5)),
        "type=1 status=0x0 reply=true tid=1 seq=5",
    ));
    rows.push(ok(
        (W, "heartbeat_reply_16", "U2: CHANGED from heartbeat_reply_16_refused_today by ghidra-icsvc-findings.md section 4: the Windows guest replies exactly 16 bytes (u64 request+1, u32 state, 4 reserved), which the Windows-shaped codec accepts", D, HeartbeatWindows),
        reply(V3, 1, V3, 0, 1, &[5, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
        "type=1 status=0x0 reply=true tid=1 seq=5",
    ));
    rows.push(ok(
        (W, "heartbeat_reply_40_windows_codec", "U2: findings section 4: bytes beyond 16 are not examined, so a 40-byte reply also reads under the Windows-shaped codec", D, HeartbeatWindows),
        reply(V3, 1, V3, 0, 1, &heartbeat::build_request(5)),
        "type=1 status=0x0 reply=true tid=1 seq=5",
    ));
    rows.push(err(
        (W, "heartbeat_reply_16_refused_by_linux_codec", "U2: findings section 4: the Linux-observed codec still refuses a 16-byte payload (it pins the recorded 0x28)", A, Heartbeat),
        reply(V3, 1, V3, 0, 1, &[5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        IcError::SizeMismatch,
    ));
    rows.push(err(
        (
            W,
            "heartbeat_reply_empty_payload",
            "U2: a header-only heartbeat reply is not a valid payload (findings section 4: the reply is 16 bytes); CHANGED to the Windows-shaped codec, whose error is Truncated",
            A,
            HeartbeatWindows,
        ),
        reply_header_only(V3, 1, V3),
        IcError::Truncated,
    ));
    rows.push(err(
        (
            W,
            "heartbeat_reply_15_bytes",
            "U2: findings section 4: the guest validator needs 16 bytes",
            D,
            HeartbeatWindows,
        ),
        reply(V3, 1, V3, 0, 1, &[5; 15]),
        IcError::Truncated,
    ));

    // U5: shutdown reply shapes.
    rows.push(ok(
        (
            W,
            "shutdown_reply_zero_payload",
            "U5: a Windows guest need not echo the request; the payload is not interpreted",
            A,
            Shutdown,
        ),
        reply(V3, 3, V3, 0, 1, &vec![0u8; shutdown::PAYLOAD_SIZE]),
        "type=3 status=0x0 reply=true tid=1 accepted",
    ));
    rows.push(ok(
        (
            W,
            "shutdown_reply_refused",
            "U5: a Windows guest refuses with a failure status",
            A,
            Shutdown,
        ),
        reply(
            V3,
            3,
            V3,
            shutdown::STATUS_FAIL,
            1,
            &vec![0u8; shutdown::PAYLOAD_SIZE],
        ),
        "type=3 status=0x80004005 reply=true tid=1 refused",
    ));
    rows.push(ok(
        (
            W,
            "shutdown_reply_header_only",
            "U5: findings section 6, confirmed by decompile: the Windows guest sends payload size 0 and the status in the header",
            D,
            Shutdown,
        ),
        reply_header_only(V3, 3, V32),
        "type=3 status=0x0 reply=true tid=1 accepted",
    ));
    rows.push(ok(
        (
            W,
            "shutdown_reply_header_only_failure",
            "U5: findings section 6: failure is the Win32 error as 0x8007xxxx in the header, here 0x80070032 (hibernate unavailable), payload size 0",
            D,
            Shutdown,
        ),
        {
            let mut h = IcHeader::parse_prefix(&reply_header_only(V3, 3, V32)).unwrap();
            h.status = 0x8007_0032;
            h.to_bytes().to_vec()
        },
        "type=3 status=0x80070032 reply=true tid=1 refused",
    ));
    rows.push(ok(
        (
            W,
            "shutdown_reply_short_payload",
            "U5: a Windows guest may answer with a payload shorter than 2060; nothing reads it",
            A,
            Shutdown,
        ),
        reply(V1, 3, V1, 0, 1, &[0u8; 4]),
        "type=3 status=0x0 reply=true tid=1 accepted",
    ));
    rows.push(ok(
        (
            W,
            "shutdown_negotiation_lists",
            "U5: a Windows guest answers a negotiation with a list longer than one",
            A,
            Negotiate,
        ),
        reply(
            V0,
            0,
            V0,
            0,
            1,
            &negotiate::build(&[V1, V3], &[V3, V31, V32]).unwrap(),
        ),
        "type=0 status=0x0 reply=true tid=1 frames=[1.0,3.0] msgs=[3.0,3.1,3.2]",
    ));

    // U7: KVP negotiation picks 5.0 or 3.0 (the host's list is 3.0, 4.0, 5.0).
    rows.push(ok(
        (
            W,
            "kvp_negotiation_reply_5_0",
            "U7: a Windows guest chooses message 5.0 with no daemon",
            A,
            Negotiate,
        ),
        reply(V0, 0, V0, 0, 1, &negotiate::build(&[V3], &[V5]).unwrap()),
        "type=0 status=0x0 reply=true tid=1 frames=[3.0] msgs=[5.0]",
    ));
    rows.push(ok(
        (
            W,
            "kvp_negotiation_reply_frame_1_0",
            "U7: a Windows guest chooses frame 1.0, message 3.0",
            A,
            Negotiate,
        ),
        reply(V0, 0, V0, 0, 1, &negotiate::build(&[V1], &[V3]).unwrap()),
        "type=0 status=0x0 reply=true tid=1 frames=[1.0] msgs=[3.0]",
    ));
    rows.push(err(
        (
            W,
            "kvp_negotiation_reply_one_zero_count",
            "U7: CHANGED (was kvp_negotiation_reply_empty_list, Invalid via the request parser) by ghidra-icsvc-findings.md section 3: a reply with exactly one zero count and a length that fits is still Invalid; only both counts zero in 8 bytes is the guest's refusal",
            A,
            NegotiateReply,
        ),
        reply(V0, 0, V0, 0, 1, &[0, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0]),
        IcError::Invalid,
    ));
    rows.push(err(
        (
            W,
            "negotiation_failure_reply_is_no_common_version",
            "U7: findings section 3, confirmed by decompile: failure is status 0 with an 8-byte all-zero payload (both counts zero); it is NoCommonVersion, not Invalid",
            D,
            NegotiateReply,
        ),
        reply(V0, 0, V0, 0, 1, &negotiate::failure_reply_payload()),
        IcError::NoCommonVersion,
    ));
    rows.push(ok(
        (
            W,
            "negotiation_success_reply_16_bytes",
            "U7: findings section 3: success is 16 bytes, one frame and one message version, header versions 0.0",
            D,
            NegotiateReply,
        ),
        reply(V0, 0, V0, 0, 1, &negotiate::build(&[V3], &[V5]).unwrap()),
        "type=0 status=0x0 reply=true tid=1 frames=[3.0] msgs=[5.0]",
    ));

    // U3 (findings section 5, confirmed by decompile): the sample is 24 bytes, flags 1 or 2, and the guest echoes it.
    let sample = |flags: u8| {
        timesync::TimeSample {
            parent_time: 133_000_000_000_000_000,
            reference_time: 7,
            flags,
            leap: 0,
            stratum: 1,
        }
        .to_payload_for(IcProfile::WindowsShaped)
        .unwrap()
    };
    rows.push(ok(
        (
            W,
            "timesync_echo_24_flags_2",
            "U3: findings section 5: a sample of 24 bytes with flags 2 (sample)",
            D,
            TimesyncWindows,
        ),
        reply(V3, 4, V4, 0, 1, &sample(2)),
        "type=4 status=0x0 reply=true tid=1 parent=133000000000000000 ref=7 flags=2",
    ));
    rows.push(ok(
        (W, "timesync_echo_24_flags_1", "U3: findings section 5: flags 1 (sync) is accepted by the guest, which then steps its clock (owner question W15)", D, TimesyncWindows),
        reply(V3, 4, V4, 0, 1, &sample(1)),
        "type=4 status=0x0 reply=true tid=1 parent=133000000000000000 ref=7 flags=1",
    ));
    let mut zero_flags = sample(2);
    zero_flags[16] = 0;
    rows.push(err(
        (
            W,
            "timesync_flags_0_refused",
            "U3: findings section 5: flags 0 (probe) fails the guest's constraint check",
            D,
            TimesyncWindows,
        ),
        reply(V3, 4, V4, 0, 1, &zero_flags),
        IcError::Invalid,
    ));
    rows.push(err(
        (
            W,
            "timesync_22_bytes_refused",
            "U3: findings section 5: the guest needs at least 0x18 bytes; the Linux sample is 22",
            D,
            TimesyncWindows,
        ),
        reply(V3, 4, V4, 0, 1, &sample(2)[..22]),
        IcError::Truncated,
    ));

    // U8: enumerate answers (layout derived from the host binary; which items Windows publishes is the assumption).
    rows.push(ok(
        (W, "kvp_enumerate_string_item", "U8: derived layout (index +4, type +8, key +0xc, value +0x10); a Windows guest publishes a UTF-16 string item such as HostName", D, KvpEnumerate),
        reply(V3, 2, V4, 0, 1, &enumerate_reply_payload(0, kvp::TYPE_STRING, "HostName", &kvp::utf16z("vm1"))),
        "type=2 status=0x0 reply=true tid=1 index=0 vtype=1 key=HostName vlen=8",
    ));
    rows.push(ok(
        (
            W,
            "kvp_enumerate_dword_item",
            "U8: a dword item",
            D,
            KvpEnumerate,
        ),
        reply(
            V3,
            2,
            V4,
            0,
            1,
            &enumerate_reply_payload(2, kvp::TYPE_DWORD, "ProcessorCount", &4u32.to_le_bytes()),
        ),
        "type=2 status=0x0 reply=true tid=1 index=2 vtype=4 key=ProcessorCount vlen=4",
    ));
    rows.push(ok(
        (
            W,
            "kvp_enumerate_qword_item",
            "U8: a qword item",
            D,
            KvpEnumerate,
        ),
        reply(
            V3,
            2,
            V4,
            0,
            1,
            &enumerate_reply_payload(3, kvp::TYPE_QWORD, "TotalMemory", &1u64.to_le_bytes()),
        ),
        "type=2 status=0x0 reply=true tid=1 index=3 vtype=11 key=TotalMemory vlen=8",
    ));
    rows.push(ok(
        (
            W,
            "kvp_enumerate_no_more_items",
            "U8: the status 0x80070103 ends the list; the payload is not read",
            D,
            KvpEnumerate,
        ),
        reply(
            V3,
            2,
            V4,
            kvp::STATUS_NO_MORE_ITEMS,
            1,
            &vec![0u8; kvp::PAYLOAD_SIZE],
        ),
        "type=2 status=0x80070103 reply=true tid=1 end",
    ));
    // A guest answering with a payload that is not a whole KVP message.
    rows.push(err(
        (
            W,
            "kvp_enumerate_short_payload",
            "U8: a payload other than 0xa14 bytes is a SizeMismatch for an item",
            D,
            KvpEnumerate,
        ),
        reply(V3, 2, V4, 0, 1, &vec![0u8; 0x200]),
        IcError::SizeMismatch,
    ));
    // Key not UTF-16: odd length, 5 bytes ("abcd" and a NUL byte) cannot be a UTF-16 string.
    let mut bad = enumerate_reply_payload(0, kvp::TYPE_STRING, "k", &kvp::utf16z("v"));
    bad[12..16].copy_from_slice(&5u32.to_le_bytes());
    rows.push(err(
        (
            W,
            "kvp_enumerate_odd_key_size",
            "U8: an odd key size is refused as Invalid",
            D,
            KvpEnumerate,
        ),
        reply(V3, 2, V4, 0, 1, &bad),
        IcError::Invalid,
    ));
    rows
}

fn reply_header_only(frame: IcVersion, msg_type: u16, message: IcVersion) -> Vec<u8> {
    IcHeader {
        frame,
        msg_type,
        message,
        payload_size: 0,
        status: 0,
        transaction_id: 1,
        flags: REPLY_FLAGS,
        reserved: 0,
    }
    .to_bytes()
    .to_vec()
}

fn all_rows() -> Vec<Row> {
    let mut rows = linux_rows();
    rows.extend(windows_rows());
    rows
}

/// Runs every row of one profile; any mismatch is collected and reported with the row's label, which for the Windows
/// profile begins with the U number.
fn assert_profile(profile: Profile) {
    let mut failures = Vec::new();
    let mut seen = 0;
    for row in all_rows().into_iter().filter(|r| r.profile == profile) {
        seen += 1;
        let got = decode(row.codec, &row.bytes);
        if got != row.expect {
            failures.push(format!(
                "{}: expected {:?}, got {:?}",
                row.label(),
                row.expect,
                got
            ));
        }
    }
    assert!(seen > 0, "profile {profile:?} has no rows");
    assert!(
        failures.is_empty(),
        "{profile:?} profile broke {} assumption(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn linux_profile_replays_the_recorded_guest() {
    assert_profile(Profile::Linux);
}

#[test]
fn windows_assumed_profile_holds_today() {
    // On failure the message lists the U numbers (each row's cite starts with one).
    assert_profile(Profile::WindowsAssumed);
}

#[test]
fn every_windows_row_is_tagged_with_a_u_number_and_no_linux_row_claims_to_be_assumed() {
    for row in all_rows() {
        match row.profile {
            Profile::WindowsAssumed => {
                assert!(
                    row.cite.starts_with('U')
                        && row.cite[1..]
                            .chars()
                            .next()
                            .is_some_and(|c| c.is_ascii_digit()),
                    "{} has no U tag",
                    row.label()
                );
                assert_ne!(row.tier, Tier::Replayed, "{}", row.label());
            }
            Profile::Linux => {
                assert_eq!(row.tier, Tier::Replayed, "{}", row.label());
                assert!(row.cite.contains("vmbus-observed.md"), "{}", row.label());
            }
        }
    }
}

#[test]
fn the_linux_heartbeat_header_is_the_recorded_bytes_and_the_reply_pairs_with_seq_plus_one() {
    let row = linux_rows()
        .into_iter()
        .find(|r| r.id == "heartbeat_reply_0x28")
        .unwrap();
    assert_eq!(&row.bytes[..HEADER_SIZE], &LINUX_HEARTBEAT_REPLY_HEADER);
    let (_, payload) = ic::parse_packet(&row.bytes, None).unwrap();
    assert!(heartbeat::is_valid_reply(8, payload));
    // A replayed reply (same seq as the request), a stale one and a skipped one are not valid.
    assert!(!heartbeat::is_valid_reply(9, payload));
    assert!(!heartbeat::is_valid_reply(7, payload));
    assert!(!heartbeat::is_valid_reply(8, &payload[..16]));
}

// ---------------------------------------------------------------------------------------------------------------
// Negative table: mutations of every valid row of both profiles
// ---------------------------------------------------------------------------------------------------------------

struct Mutation {
    name: &'static str,
    apply: fn(&mut Vec<u8>),
    applies: fn(&Row) -> bool,
    /// `None`: still accepted. `Some(e)`: refused with exactly `e`.
    expect: Option<IcError>,
}

fn any(_: &Row) -> bool {
    true
}
/// A header-only reply (the Windows shutdown reply) has no payload to cut or to declare empty.
fn has_payload(r: &Row) -> bool {
    r.bytes.len() > HEADER_SIZE
}
fn shutdown_row(r: &Row) -> bool {
    r.codec == Codec::Shutdown
}
fn negotiate_row(r: &Row) -> bool {
    r.codec == Codec::Negotiate
}
fn kvp_header_row(r: &Row) -> bool {
    r.codec == Codec::KvpHeader
}
fn kvp_item_row(r: &Row) -> bool {
    r.codec == Codec::KvpEnumerate && r.expect.as_ref().is_ok_and(|d| d.contains("key="))
}

fn set_at(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

fn mutations() -> Vec<Mutation> {
    use IcError::{Invalid, SizeMismatch, TooLong, Truncated};
    vec![
        Mutation {
            name: "empty",
            apply: |b| b.clear(),
            applies: any,
            expect: Some(Truncated),
        },
        Mutation {
            name: "cut_to_19_bytes",
            apply: |b| b.truncate(HEADER_SIZE - 1),
            applies: any,
            expect: Some(Truncated),
        },
        Mutation {
            name: "last_byte_missing",
            apply: |b| {
                b.pop();
            },
            applies: has_payload,
            expect: Some(SizeMismatch),
        },
        Mutation {
            name: "one_extra_byte",
            apply: |b| b.push(0),
            applies: any,
            expect: Some(SizeMismatch),
        },
        Mutation {
            name: "payload_size_field_zero",
            apply: |b| set_at(b, 10, &[0, 0]),
            applies: has_payload,
            expect: Some(SizeMismatch),
        },
        Mutation {
            name: "payload_size_field_ffff",
            apply: |b| set_at(b, 10, &[0xff, 0xff]),
            applies: any,
            expect: Some(SizeMismatch),
        },
        Mutation {
            name: "over_max_packet",
            apply: |b| b.resize(MAX_PACKET + 1, 0),
            applies: any,
            expect: Some(TooLong),
        },
        Mutation {
            name: "reserved_header_bytes_set",
            apply: |b| set_at(b, 18, &[0xff, 0xff]),
            applies: any,
            expect: None,
        },
        Mutation {
            name: "shutdown_flags_request_value",
            apply: |b| b[17] = REQUEST_FLAGS,
            applies: shutdown_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "shutdown_flags_bit2_cleared",
            apply: |b| b[17] = 1,
            applies: shutdown_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "shutdown_flags_zero",
            apply: |b| b[17] = 0,
            applies: shutdown_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "shutdown_flags_reserved_bits_set",
            apply: |b| b[17] |= 0xf0,
            applies: shutdown_row,
            expect: None,
        },
        Mutation {
            name: "shutdown_wrong_message_type",
            apply: |b| set_at(b, 4, &[0xff, 0x7f]),
            applies: shutdown_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "negotiate_zero_frame_count",
            apply: |b| set_at(b, HEADER_SIZE, &[0, 0]),
            applies: negotiate_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "negotiate_zero_message_count",
            apply: |b| set_at(b, HEADER_SIZE + 2, &[0, 0]),
            applies: negotiate_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "negotiate_frame_count_65",
            apply: |b| set_at(b, HEADER_SIZE, &[65, 0]),
            applies: negotiate_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "negotiate_count_beyond_data",
            apply: |b| set_at(b, HEADER_SIZE, &[9, 0]),
            applies: negotiate_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "negotiate_reserved_bytes_set",
            apply: |b| set_at(b, HEADER_SIZE + 4, &[0xff; 4]),
            applies: negotiate_row,
            expect: None,
        },
        Mutation {
            name: "kvp_pool_4",
            apply: |b| b[HEADER_SIZE + 1] = 4,
            applies: kvp_header_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "kvp_pool_ff",
            apply: |b| b[HEADER_SIZE + 1] = 0xff,
            applies: kvp_header_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "kvp_unknown_operation_still_parses_header",
            apply: |b| b[HEADER_SIZE] = 0x7f,
            applies: kvp_header_row,
            expect: None,
        },
        Mutation {
            name: "kvp_item_key_size_zero",
            apply: |b| set_at(b, HEADER_SIZE + 0xc, &0u32.to_le_bytes()),
            applies: kvp_item_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "kvp_item_key_size_0x202",
            apply: |b| set_at(b, HEADER_SIZE + 0xc, &0x202u32.to_le_bytes()),
            applies: kvp_item_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "kvp_item_value_size_0x802",
            apply: |b| set_at(b, HEADER_SIZE + 0x10, &0x802u32.to_le_bytes()),
            applies: kvp_item_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "kvp_item_value_size_u32_max",
            apply: |b| set_at(b, HEADER_SIZE + 0x10, &u32::MAX.to_le_bytes()),
            applies: kvp_item_row,
            expect: Some(Invalid),
        },
        Mutation {
            name: "kvp_item_unknown_value_type",
            apply: |b| set_at(b, HEADER_SIZE + 8, &7u32.to_le_bytes()),
            applies: kvp_item_row,
            expect: Some(Invalid),
        },
    ]
}

#[test]
fn negative_table_over_every_valid_row_of_both_profiles() {
    let table = mutations();
    let mut failures = Vec::new();
    let mut cases = 0;
    for row in all_rows().into_iter().filter(|r| r.expect.is_ok()) {
        for m in table.iter().filter(|m| (m.applies)(&row)) {
            cases += 1;
            let mut bytes = row.bytes.clone();
            (m.apply)(&mut bytes);
            let got = decode(row.codec, &bytes);
            let good = match m.expect {
                None => got.is_ok(),
                Some(e) => got == Err(e),
            };
            if !good {
                failures.push(format!(
                    "{} + {}: expected {:?}, got {:?}",
                    row.label(),
                    m.name,
                    m.expect
                        .map_or_else(|| "accepted".to_owned(), |e| format!("{e:?}")),
                    got
                ));
            }
        }
    }
    assert!(cases > 150, "only {cases} negative cases ran");
    assert!(
        failures.is_empty(),
        "{} failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn every_strict_prefix_and_every_single_byte_flip_is_bounded_and_typed() {
    for row in all_rows() {
        // Prefixes: the first mismatch is Truncated under the header, SizeMismatch after it.
        for len in 0..row.bytes.len() {
            let want = if len < HEADER_SIZE {
                IcError::Truncated
            } else {
                IcError::SizeMismatch
            };
            assert_eq!(
                decode(row.codec, &row.bytes[..len]),
                Err(want),
                "{} prefix {len}",
                row.label()
            );
        }
        // Flips of the header and the first payload bytes: must return, never panic; an accepted packet is whole.
        for i in 0..row.bytes.len().min(0x40) {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut b = row.bytes.clone();
                b[i] ^= mask;
                let r = decode(row.codec, &b);
                if r.is_ok() {
                    let (h, p) = ic::parse_packet(&b, None).unwrap();
                    assert_eq!(
                        usize::from(h.payload_size),
                        p.len(),
                        "{} flip {i}",
                        row.label()
                    );
                    assert!(b.len() <= MAX_PACKET);
                }
            }
        }
    }
}

// Seeded wander over headers and payload sizes: bounded, no panic.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[test]
fn seeded_garbage_never_panics_through_any_codec() {
    let codecs = [
        Codec::Heartbeat,
        Codec::HeartbeatWindows,
        Codec::NegotiateReply,
        Codec::TimesyncWindows,
        Codec::Negotiate,
        Codec::Shutdown,
        Codec::KvpHeader,
        Codec::KvpEnumerate,
    ];
    let mut rng = Rng(0x1c_c0f0_0001 | 1);
    for _ in 0..3000 {
        let len = (rng.next() % 90) as usize;
        let mut b: Vec<u8> = (0..len).map(|_| (rng.next() >> 24) as u8).collect();
        // Make half of them size-consistent so the codecs behind the framing are reached.
        if len >= HEADER_SIZE && rng.next() % 2 == 0 {
            let size = (len - HEADER_SIZE) as u16;
            b[10..12].copy_from_slice(&size.to_le_bytes());
        }
        for c in codecs {
            if let Ok(s) = decode(c, &b) {
                assert!(!s.is_empty());
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Version handling
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn negotiated_versions_are_enforced_on_non_negotiation_packets_only() {
    let agreed = IcVersions {
        frame: V3,
        message: V32,
    };
    let linux = linux_rows()
        .into_iter()
        .find(|r| r.id == "shutdown_reply_status0")
        .unwrap();
    // Linux: frame 3.0 / message 3.2 is the pair the guest chose.
    assert!(ic::parse_packet(&linux.bytes, Some(&agreed)).is_ok());
    // Wrong version (message 3.1 negotiated): refused with the typed error.
    let wrong = IcVersions {
        frame: V3,
        message: V31,
    };
    assert_eq!(
        ic::parse_packet(&linux.bytes, Some(&wrong)),
        Err(IcError::VersionMismatch)
    );
    let wrong_frame = IcVersions {
        frame: V1,
        message: V32,
    };
    assert_eq!(
        ic::parse_packet(&linux.bytes, Some(&wrong_frame)),
        Err(IcError::VersionMismatch)
    );
    // Zero versions are accepted whatever was agreed (the host's own requests carry zeros).
    let zero = reply(V0, 3, V0, 0, 1, &vec![0u8; shutdown::PAYLOAD_SIZE]);
    assert!(ic::parse_packet(&zero, Some(&wrong)).is_ok());
    // Only one half zero is a mismatch.
    let half = reply(V3, 3, V0, 0, 1, &vec![0u8; shutdown::PAYLOAD_SIZE]);
    assert_eq!(
        ic::parse_packet(&half, Some(&agreed)),
        Err(IcError::VersionMismatch)
    );
    // A negotiation packet is exempt, whatever its header versions.
    let neg = linux_rows()
        .into_iter()
        .find(|r| r.id == "shutdown_negotiation_reply")
        .unwrap();
    assert!(ic::parse_packet(&neg.bytes, Some(&wrong)).is_ok());
    // Windows-assumed (U5): a guest that replies with message 3.0 after agreeing 3.2 is refused, not tolerated.
    let w = reply(V3, 3, V3, 0, 1, &vec![0u8; shutdown::PAYLOAD_SIZE]);
    assert_eq!(
        ic::parse_packet(&w, Some(&agreed)),
        Err(IcError::VersionMismatch),
        "U5: reply versions that differ from the negotiated pair are refused"
    );
}

struct PickRow {
    profile: Profile,
    id: &'static str,
    cite: &'static str,
    ours: &'static [IcVersion],
    theirs: &'static [IcVersion],
    chosen: Option<IcVersion>,
}

fn pick_rows() -> Vec<PickRow> {
    use Profile::{Linux as L, WindowsAssumed as W};
    vec![
        PickRow {
            profile: L,
            id: "shutdown_frame",
            cite: "vmbus-observed.md 'Shutdown negotiation': host offers 1.0 and 3.0, guest chose 3.0",
            ours: &[V1, V3],
            theirs: &[V3],
            chosen: Some(V3),
        },
        PickRow {
            profile: L,
            id: "shutdown_message",
            cite: "vmbus-observed.md 'Shutdown negotiation': host offers 1.0, 3.0, 3.1, 3.2, guest chose 3.2",
            ours: &[V1, V3, V31, V32],
            theirs: &[V3, V31, V32],
            chosen: Some(V32),
        },
        PickRow {
            profile: L,
            id: "kvp_message",
            cite: "vmbus-observed.md 'KVP negotiation once a userspace daemon registers': host offers 3.0, 4.0, 5.0, guest chose 4.0",
            ours: &[V3, V4, V5],
            theirs: &[V3, V4],
            chosen: Some(V4),
        },
        PickRow {
            profile: W,
            id: "kvp_message_5_0",
            cite: "U7: a Windows guest that supports all three is given 5.0",
            ours: &[V3, V4, V5],
            theirs: &[V3, V4, V5],
            chosen: Some(V5),
        },
        PickRow {
            profile: W,
            id: "shutdown_frame_1_0_only",
            cite: "U5: a Windows guest that supports only frame 1.0 is given 1.0",
            ours: &[V1, V3],
            theirs: &[V1],
            chosen: Some(V1),
        },
        PickRow {
            profile: W,
            id: "no_common_version",
            cite: "U5: no common version is None, not a guess",
            ours: &[V1, V3],
            theirs: &[V4, V5],
            chosen: None,
        },
    ]
}

#[test]
fn version_choice_table() {
    for r in pick_rows() {
        assert_eq!(
            negotiate::pick(r.ours, r.theirs),
            r.chosen,
            "{:?}/{} [{}] pick",
            r.profile,
            r.id,
            r.cite
        );
        assert_eq!(
            negotiate::pick_highest(r.ours, r.theirs),
            r.chosen,
            "{:?}/{} [{}] pick_highest",
            r.profile,
            r.id,
            r.cite
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Host-built messages parse back to the expected bytes
// ---------------------------------------------------------------------------------------------------------------

fn request_packet(msg_type: u16, tid: u8, payload: &[u8]) -> Vec<u8> {
    ic::write_packet(
        &IcHeader::request(msg_type, payload.len() as u16, tid),
        payload,
    )
    .unwrap()
}

#[test]
fn host_heartbeat_request_golden_bytes_and_parse_back() {
    let packet = request_packet(heartbeat::MESSAGE_TYPE, 1, &heartbeat::build_request(7));
    // Header: zero versions, type 1, size 0x28, status 0, tid 1, flags 3. U2: the host sends 40 bytes, not 16.
    let mut want = vec![
        0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0x28, 0, 0, 0, 0, 0, 1, 3, 0, 0,
    ];
    want.extend_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0]);
    want.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        packet, want,
        "U2: the heartbeat request is 40 bytes of payload"
    );
    let (h, p) = ic::parse_packet(&packet, None).unwrap();
    assert_eq!(
        (h.msg_type, h.flags, h.is_reply(), h.transaction_id),
        (1, 3, false, 1)
    );
    assert_eq!(heartbeat::seq(p), Ok(7));
}

#[test]
fn host_negotiation_requests_golden_bytes_and_parse_back() {
    // Shutdown: frames 1.0, 3.0; messages 1.0, 3.0, 3.1, 3.2 (vmbus-observed.md 'Shutdown negotiation').
    let s = negotiate::build(&negotiate::HOST_FRAME_VERSIONS, &[V1, V3, V31, V32]).unwrap();
    let want_s: Vec<u8> = [
        &[2u8, 0, 4, 0, 0, 0, 0, 0][..],
        &[1, 0, 0, 0, 3, 0, 0, 0],
        &[1, 0, 0, 0, 3, 0, 0, 0, 3, 0, 1, 0, 3, 0, 2, 0],
    ]
    .concat();
    assert_eq!(s, want_s);
    assert_eq!(
        negotiate::parse(&s).unwrap(),
        (vec![V1, V3], vec![V1, V3, V31, V32])
    );
    // KVP: messages 3.0, 4.0, 5.0 (vmbus-observed.md 'KVP negotiation: not answered').
    let k = negotiate::build(&negotiate::HOST_FRAME_VERSIONS, &[V3, V4, V5]).unwrap();
    let want_k: Vec<u8> = [
        &[2u8, 0, 3, 0, 0, 0, 0, 0][..],
        &[1, 0, 0, 0, 3, 0, 0, 0],
        &[3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0],
    ]
    .concat();
    assert_eq!(k, want_k);
    // As whole packets with the negotiation type, request flags and tid.
    for payload in [&s, &k] {
        let packet = request_packet(ic::NEGOTIATE_TYPE, 1, payload);
        let (h, p) = ic::parse_packet(&packet, None).unwrap();
        assert_eq!(
            (h.msg_type, h.flags, h.is_reply()),
            (0, REQUEST_FLAGS, false)
        );
        assert_eq!(p, payload.as_slice());
    }
}

#[test]
fn host_shutdown_request_golden_bytes_and_parse_back() {
    let req = shutdown::ShutdownRequest {
        reason_code: 0,
        timeout_seconds: 30,
        flags: 0,
        message: "hvmkit shutdown request".to_owned(),
    };
    let packet = req.to_packet(1).unwrap();
    // 0x14 header (size 0x80c = 2060), then reason 0, timeout 30, flags 0, the text.
    assert_eq!(
        &packet[..HEADER_SIZE],
        &[
            0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0x0c, 0x08, 0, 0, 0, 0, 1, 3, 0, 0
        ]
    );
    assert_eq!(
        &packet[HEADER_SIZE..HEADER_SIZE + 12],
        &[0, 0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        &packet[HEADER_SIZE + 12..HEADER_SIZE + 12 + 23],
        b"hvmkit shutdown request"
    );
    assert_eq!(packet.len(), HEADER_SIZE + shutdown::PAYLOAD_SIZE);
    let (h, p) = ic::parse_packet(&packet, None).unwrap();
    assert_eq!(shutdown::ShutdownRequest::from_payload(p).unwrap(), req);
    assert_eq!(h.msg_type, shutdown::MESSAGE_TYPE);
    // With the versions the Linux guest negotiated, the same packet is accepted; with others it is not.
    let mut h2 = h;
    h2.frame = V3;
    h2.message = V32;
    let versioned = ic::write_packet(&h2, p).unwrap();
    assert!(
        ic::parse_packet(
            &versioned,
            Some(&IcVersions {
                frame: V3,
                message: V32
            })
        )
        .is_ok()
    );
    assert_eq!(
        ic::parse_packet(
            &versioned,
            Some(&IcVersions {
                frame: V3,
                message: V3
            })
        ),
        Err(IcError::VersionMismatch)
    );
    // The reply to it, built by the host-side helper, reads back as accepted and as refused.
    for (r, accepted) in [
        (shutdown::ShutdownReply::accepted(), true),
        (
            shutdown::ShutdownReply {
                status: shutdown::STATUS_FAIL,
            },
            false,
        ),
    ] {
        let rp = r.to_packet(&packet).unwrap();
        let (rh, back) = shutdown::ShutdownReply::from_packet(&rp).unwrap();
        assert_eq!(
            (back.is_accepted(), rh.flags, rh.transaction_id),
            (accepted, REPLY_FLAGS, 1)
        );
    }
    // A reply built from a reply is refused.
    let rp = shutdown::ShutdownReply::accepted()
        .to_packet(&packet)
        .unwrap();
    assert_eq!(
        shutdown::ShutdownReply::accepted().to_packet(&rp),
        Err(IcError::Invalid)
    );
}

#[test]
fn u5_shutdown_flags_are_passed_through_and_only_bit_0_is_force() {
    for (flags, forced) in [
        (0u32, false),
        (1, true),
        (2, false),
        (3, true),
        (0xffff_fffe, false),
        (u32::MAX, true),
    ] {
        let req = shutdown::ShutdownRequest {
            reason_code: 0xffff_ffff,
            timeout_seconds: u32::MAX,
            flags,
            message: String::new(),
        };
        let back = shutdown::ShutdownRequest::from_payload(&req.to_payload().unwrap()).unwrap();
        assert_eq!(
            back, req,
            "U5: reserved flag bits and reason round-trip unchanged"
        );
        assert_eq!(
            back.is_forced(),
            forced,
            "U5: FLAG_FORCE is bit 0 (a constant of hvmkit's, not observed)"
        );
    }
    assert_eq!(shutdown::FLAG_FORCE, 1, "U5");
}

#[test]
fn shutdown_message_and_payload_bounds() {
    let mk = |message: String| shutdown::ShutdownRequest {
        reason_code: 0,
        timeout_seconds: 0,
        flags: 0,
        message,
    };
    assert!(mk("a".repeat(2047)).to_payload().is_ok());
    assert_eq!(mk("a".repeat(2048)).to_payload(), Err(IcError::TooLong));
    assert_eq!(mk("a".repeat(100_000)).to_packet(1), Err(IcError::TooLong));
    // Every payload length but the exact one is a SizeMismatch (zero length included).
    let good = mk(String::new()).to_payload().unwrap();
    for len in 0..=shutdown::PAYLOAD_SIZE + 8 {
        let mut p = good.clone();
        p.resize(len, 0);
        let r = shutdown::ShutdownRequest::from_payload(&p);
        if len == shutdown::PAYLOAD_SIZE {
            assert!(r.is_ok());
        } else {
            assert_eq!(r, Err(IcError::SizeMismatch), "len {len}");
        }
    }
    // No terminator, and invalid UTF-8, are Invalid.
    let mut p = good.clone();
    p[12..].fill(b'x');
    assert_eq!(
        shutdown::ShutdownRequest::from_payload(&p),
        Err(IcError::Invalid)
    );
    let mut p = good;
    p[12] = 0xff;
    assert_eq!(
        shutdown::ShutdownRequest::from_payload(&p),
        Err(IcError::Invalid)
    );
}

#[test]
fn host_kvp_requests_golden_bytes_and_parse_back() {
    let key = kvp::utf16z("Key");
    let value = kvp::utf16z("Value");
    // Enumerate: op 3, pool, index at +4.
    for pool in 0..kvp::POOL_COUNT {
        let p = kvp::build_enumerate(pool, 0x0102_0304).unwrap();
        assert_eq!(p.len(), kvp::PAYLOAD_SIZE);
        assert_eq!(&p[..8], &[3, pool, 0, 0, 4, 3, 2, 1]);
        assert!(p[8..].iter().all(|&b| b == 0));
        assert_eq!(
            kvp::read_request_header(&p),
            Ok((kvp::Operation::Enumerate, pool))
        );
        let packet = request_packet(kvp::MESSAGE_TYPE, 1, &p);
        assert_eq!(
            decode(Codec::KvpHeader, &packet),
            Ok(format!(
                "type=2 status=0x0 reply=false tid=1 op=Enumerate pool={pool}"
            ))
        );
    }
    assert_eq!(kvp::build_enumerate(4, 0), Err(IcError::Invalid));
    // Set: type +4, key size +8, value size +0xc, key +0x10, value +0x210.
    let set = kvp::build_set(3, kvp::TYPE_STRING, &key, &value).unwrap();
    assert_eq!(
        &set[..16],
        &[1, 3, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0, 12, 0, 0, 0]
    );
    assert_eq!(&set[0x10..0x10 + key.len()], key.as_slice());
    assert_eq!(&set[0x210..0x210 + value.len()], value.as_slice());
    let parsed = kvp::parse_set(&set).unwrap();
    assert_eq!(
        (parsed.pool, parsed.value_type, parsed.key, parsed.value),
        (3, 1, key.clone(), value)
    );
    // Delete: key size +4, key +8.
    let del = kvp::build_delete(0, &key).unwrap();
    assert_eq!(&del[..8], &[2, 0, 0, 0, 8, 0, 0, 0]);
    assert_eq!(
        kvp::parse_key_only(&del, kvp::Operation::Delete),
        Ok((0, key.clone()))
    );
    // Pools the host never sets in.
    assert_eq!(
        kvp::build_set(1, kvp::TYPE_DWORD, &key, &[0; 4]),
        Err(IcError::Invalid)
    );
    assert_eq!(kvp::build_delete(2, &key), Err(IcError::Invalid));
}

#[test]
fn kvp_key_value_and_size_boundaries() {
    // Key: 4 to 0x200 bytes of NUL-terminated UTF-16 with no earlier NUL; zero length and the bare terminator refused.
    assert!(!kvp::is_valid_key(&[]));
    assert!(!kvp::is_valid_key(&[0, 0]));
    assert!(kvp::is_valid_key(&[b'a', 0, 0, 0]));
    assert!(!kvp::is_valid_key(&[b'a', 0, 0]));
    let long_ok = kvp::utf16z(&"k".repeat(0xff));
    assert_eq!(long_ok.len(), 0x200);
    assert!(kvp::is_valid_key(&long_ok));
    assert!(!kvp::is_valid_key(&kvp::utf16z(&"k".repeat(0x100))));
    // Values by type: strings 2..=0x800 bytes, dword exactly 4, qword exactly 8, others refused.
    assert!(kvp::is_valid_value(kvp::TYPE_STRING, &[0, 0]));
    assert!(!kvp::is_valid_value(kvp::TYPE_STRING, &[]));
    assert!(!kvp::is_valid_value(
        kvp::TYPE_STRING,
        &kvp::utf16z(&"v".repeat(0x400))
    ));
    assert!(kvp::is_valid_value(
        kvp::TYPE_EXPAND_STRING,
        &kvp::utf16z(&"v".repeat(0x3ff))
    ));
    assert!(!kvp::is_valid_value(kvp::TYPE_DWORD, &[0; 3]));
    assert!(!kvp::is_valid_value(kvp::TYPE_QWORD, &[0; 4]));
    assert!(!kvp::is_valid_value(3, &[0; 4]));
    assert!(!kvp::is_valid_value(0, &[]));
    // Request payload: every length but the fixed one is a SizeMismatch; zero length included.
    let good = kvp::build_enumerate(0, 0).unwrap();
    for len in 0..=kvp::PAYLOAD_SIZE + 8 {
        let mut p = good.clone();
        p.resize(len, 0);
        let r = kvp::read_request_header(&p);
        if len == kvp::PAYLOAD_SIZE {
            assert!(r.is_ok());
        } else {
            assert_eq!(r, Err(IcError::SizeMismatch), "len {len}");
        }
    }
}

#[test]
fn kvp_store_replies_to_a_guest_request_with_typed_statuses_and_a_bounded_pool() {
    let mut store = KvpStore::new();
    let key = kvp::utf16z("k");
    let set = kvp::build_set(0, kvp::TYPE_STRING, &key, &kvp::utf16z("v")).unwrap();
    let packet = request_packet(kvp::MESSAGE_TYPE, 7, &set);
    let r = store.handle_packet(&packet, None).unwrap();
    let (h, p) = ic::parse_packet(&r, None).unwrap();
    assert_eq!(
        (h.status, h.flags, h.transaction_id, p.len()),
        (kvp::STATUS_OK, REPLY_FLAGS, 7, kvp::PAYLOAD_SIZE)
    );
    // Enumerate past the end: the header status is the end-of-list status.
    let en = request_packet(kvp::MESSAGE_TYPE, 8, &kvp::build_enumerate(0, 5).unwrap());
    let r = store.handle_packet(&en, None).unwrap();
    assert_eq!(
        ic::parse_packet(&r, None).unwrap().0.status,
        kvp::STATUS_NO_MORE_ITEMS
    );
    // A reply as a request, and another message type, are Invalid.
    assert_eq!(store.handle_packet(&r, None), Err(IcError::Invalid));
    assert_eq!(
        store.handle_packet(&request_packet(1, 1, &[0u8; 40]), None),
        Err(IcError::Invalid)
    );
    // Growth is bounded: the 1025th distinct key in a pool is refused.
    let mut s = KvpStore::new();
    for i in 0..MAX_ITEMS_PER_POOL {
        s.set(
            0,
            kvp::TYPE_DWORD,
            &kvp::utf16z(&format!("key{i}")),
            &[0; 4],
        )
        .unwrap();
    }
    assert_eq!(
        s.set(0, kvp::TYPE_DWORD, &kvp::utf16z("one-more"), &[0; 4]),
        Err(IcError::Invalid)
    );
    assert_eq!(s.len(0), MAX_ITEMS_PER_POOL);
}

#[test]
fn negotiation_payload_bounds() {
    // 64 versions each way is the most; 65 is Invalid both ways; empty lists are Invalid.
    let many = |n: usize| {
        (0..n)
            .map(|i| IcVersion::new(i as u16 + 1, 0))
            .collect::<Vec<_>>()
    };
    let ok = negotiate::build(&many(64), &many(64)).unwrap();
    assert_eq!(ok.len(), 8 + 4 * 128);
    assert!(negotiate::parse(&ok).is_ok());
    assert_eq!(negotiate::build(&many(65), &[V3]), Err(IcError::Invalid));
    assert_eq!(negotiate::build(&[V3], &many(65)), Err(IcError::Invalid));
    assert_eq!(negotiate::build(&[], &[V3]), Err(IcError::Invalid));
    assert_eq!(negotiate::build(&[V3], &[]), Err(IcError::Invalid));
    // Every prefix of a valid payload: under 8 bytes Truncated, then Invalid, and only the whole thing parses.
    let good = negotiate::build(&[V1, V3], &[V3, V4, V5]).unwrap();
    for len in 0..good.len() {
        let want = if len < 8 {
            IcError::Truncated
        } else {
            IcError::Invalid
        };
        assert_eq!(negotiate::parse(&good[..len]), Err(want), "prefix {len}");
    }
    assert!(negotiate::parse(&good).is_ok());
    let mut longer = good.clone();
    longer.extend_from_slice(&[0; 4]);
    assert_eq!(negotiate::parse(&longer), Err(IcError::Invalid));
}

#[test]
fn packet_size_limits_are_exact() {
    // The largest payload writes and parses; one more is TooLong on write; an empty payload is Invalid on write.
    let big = vec![0u8; MAX_PAYLOAD];
    let h = IcHeader::request(9, MAX_PAYLOAD as u16, 1);
    let packet = ic::write_packet(&h, &big).unwrap();
    assert_eq!(packet.len(), MAX_PACKET);
    assert!(ic::parse_packet(&packet, None).is_ok());
    assert_eq!(
        ic::write_packet(
            &IcHeader::request(9, MAX_PAYLOAD as u16 + 1, 1),
            &vec![0u8; MAX_PAYLOAD + 1]
        ),
        Err(IcError::TooLong)
    );
    assert_eq!(
        ic::write_packet(&IcHeader::request(9, 0, 1), &[]),
        Err(IcError::Invalid)
    );
    assert_eq!(
        ic::write_packet(&IcHeader::request(9, 5, 1), &[0; 4]),
        Err(IcError::SizeMismatch)
    );
    // A zero-length payload on the wire parses (header only) and reaches the codec as an empty slice.
    let empty = IcHeader::request(1, 0, 1).to_bytes();
    let (hh, p) = ic::parse_packet(&empty, None).unwrap();
    assert_eq!((hh.payload_size, p.len()), (0, 0));
    assert_eq!(heartbeat::seq(p), Err(IcError::SizeMismatch));
    assert_eq!(negotiate::parse(p), Err(IcError::Truncated));
    assert_eq!(kvp::read_request_header(p), Err(IcError::SizeMismatch));
    assert_eq!(
        shutdown::ShutdownRequest::from_payload(p),
        Err(IcError::SizeMismatch)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Framing: the pipe header (vmbus-observed.md 'Rings and packets', last bullet) is the transport's, not the codec's
// ---------------------------------------------------------------------------------------------------------------

/// The observed layout: u32 flags (1), u32 size of the IC message that follows.
fn pipe(message: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + message.len());
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&(message.len() as u32).to_le_bytes());
    v.extend_from_slice(message);
    v
}

fn unpipe(buf: &[u8]) -> Result<&[u8], &'static str> {
    let head = buf.get(..8).ok_or("short")?;
    if head[..4] != 1u32.to_le_bytes() {
        return Err("flags");
    }
    let size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
    if size != buf.len() - 8 {
        return Err("size");
    }
    Ok(&buf[8..])
}

#[test]
fn pipe_framing_layout_and_what_the_codec_does_without_stripping_it() {
    for row in all_rows() {
        let framed = pipe(&row.bytes);
        assert_eq!(&framed[..4], &[1, 0, 0, 0], "{}", row.label());
        assert_eq!(
            u32::from_le_bytes([framed[4], framed[5], framed[6], framed[7]]) as usize,
            row.bytes.len()
        );
        // Stripped, the codec sees exactly what it saw before.
        assert_eq!(
            decode(row.codec, unpipe(&framed).unwrap()),
            decode(row.codec, &row.bytes),
            "{}",
            row.label()
        );
        // Unstripped (the 8-byte misread the Linux guest suffered, ic/mod.rs): never accepted as a packet of this shape.
        assert!(
            decode(row.codec, &framed).is_err() || row.expect.is_err(),
            "{} accepted with a pipe header",
            row.label()
        );
    }
    // The transport's own refusals, pinned: short, flags other than 1, size that disagrees, zero-length message.
    assert_eq!(unpipe(&[1, 0, 0, 0]), Err("short"));
    assert_eq!(unpipe(&[0, 0, 0, 0, 0, 0, 0, 0]), Err("flags"));
    assert_eq!(unpipe(&[2, 0, 0, 0, 0, 0, 0, 0]), Err("flags"));
    assert_eq!(unpipe(&[1, 0, 0, 0, 4, 0, 0, 0, 1]), Err("size"));
    let zero = pipe(&[]);
    assert_eq!(unpipe(&zero), Ok(&[][..]));
    assert_eq!(
        decode(Codec::Heartbeat, unpipe(&zero).unwrap()),
        Err(IcError::Truncated)
    );
}
