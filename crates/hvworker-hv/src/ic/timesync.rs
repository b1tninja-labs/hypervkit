//! Time synchronisation (message type 4): the negotiation request the host sends on a time-sync channel, the 22-byte
//! sample payload, and a `ClockSource` that supplies the two clocks a sample carries.
//!
//! What is observed and what is not. The sample layout and the request headers below are exactly the bytes the
//! monitor's inline builder has sent since the first Linux run (`hvworker-vm` `services.rs`, `hvworker-sys`
//! `tests/linux.rs`): frame 3.0, message 4.0, a 22-byte payload of parent time, reference time, flags 1, leap 0,
//! stratum 1 and three zero bytes. A real Linux guest answered that request with status 0 and reply flags 5
//! (`docs/vmbus-observed.md`, ROADMAP `ic.guestcheck`). Everything else is **unconfirmed**: the field names, the flag
//! meanings, the time base of the two clocks and the message versions a Windows guest accepts come from memory of the
//! public Linux headers, and no source read in this project settles them (plan items U3 and U4 of
//! `docs/windows-guest-services-plan.md`, closed by R0 or R9). Nothing here says what a Windows guest does with a sample.
//!
//! Pure byte slicing and a trait: no I/O, no partition. `SystemClock` reads the host wall clock; every test uses a
//! `FixedClock`.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::{IcError, IcHeader, IcVersion, MAX_PAYLOAD, NEGOTIATE_TYPE, negotiate, write_packet};

/// Message type of time synchronisation (the value the monitor has sent and a Linux guest answered).
pub const MESSAGE_TYPE: u16 = 4;
/// Payload size of a sample: two u64, then flags, leap, stratum and three reserved bytes (22).
pub const PAYLOAD_SIZE: usize = 22;
/// Framework version of the sample request the monitor has sent (observed: a Linux guest answered it).
pub const FRAME_VERSION: IcVersion = IcVersion::new(3, 0);
/// Message version of the sample request the monitor has sent (observed: a Linux guest answered it).
pub const MESSAGE_VERSION: IcVersion = IcVersion::new(4, 0);
/// Framework versions the negotiation request offers (as the monitor has offered them).
pub const OFFERED_FRAME_VERSIONS: [IcVersion; 2] = [IcVersion::new(1, 0), IcVersion::new(3, 0)];
/// Message versions the negotiation request offers (as the monitor has offered them; unconfirmed for Windows, U4).
pub const OFFERED_MESSAGE_VERSIONS: [IcVersion; 2] = [IcVersion::new(3, 0), IcVersion::new(4, 0)];

/// Flags value 0. Unconfirmed (U3): from memory, "probe", a sample the guest is not asked to apply.
pub const FLAG_PROBE: u8 = 0;
/// Flags bit 0. Unconfirmed (U3) beyond the observation that a Linux guest answered a request carrying it with status 0:
/// from memory, "sync", a sample the guest is asked to apply.
pub const FLAG_SYNC: u8 = 1;
/// Flags bit 1. Unconfirmed (U3): from memory, "sample", a periodic sample.
pub const FLAG_SAMPLE: u8 = 2;
/// The flag bits this module has a name for. Bits outside it are carried as they are and reported by
/// [`TimeSample::has_unknown_flags`]; whether a guest accepts them is unconfirmed (U3).
pub const KNOWN_FLAG_BITS: u8 = FLAG_SYNC | FLAG_SAMPLE;

/// Ticks of [`ClockSource::host_utc`] between 1601-01-01 and 1970-01-01 (100 ns units). The 1601 epoch of the parent time
/// is unconfirmed (U3); it is what the monitor's constant already looks like (a 2025 date in 100 ns units).
pub const UNIX_EPOCH_AS_TICKS: u64 = 116_444_736_000_000_000;

/// Parent time the monitor's inline builder sent: a constant, kept as the default so the bytes do not change.
pub const LEGACY_PARENT_TIME: u64 = 134_100_000_000_000_000;
/// Reference time the monitor's inline builder sent.
pub const LEGACY_REFERENCE_TIME: u64 = 0;
/// Leap field the monitor's inline builder sent.
pub const LEGACY_LEAP: u8 = 0;
/// Stratum field the monitor's inline builder sent.
pub const LEGACY_STRATUM: u8 = 1;

/// The two clocks a sample carries. Both are 100 ns tick counts; the epoch of the first is 1601 and the base of the second
/// is the hypervisor reference counter, both **unconfirmed** (U3).
pub trait ClockSource {
    /// Host UTC as 100 ns ticks since 1601-01-01 (unconfirmed, U3).
    fn host_utc(&self) -> u64;
    /// The partition reference time in 100 ns ticks (unconfirmed, U3: how a guest uses it).
    fn reference_time(&self) -> u64;
}

/// A clock that returns what it was given: the injectable source for tests, and, as [`FixedClock::LEGACY`], the constant
/// pair the monitor has always sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedClock {
    /// Returned by [`ClockSource::host_utc`].
    pub host_utc: u64,
    /// Returned by [`ClockSource::reference_time`].
    pub reference_time: u64,
}

impl FixedClock {
    /// The constants of the inline builder this module replaces; the default source, so no observable byte changes.
    pub const LEGACY: Self = Self {
        host_utc: LEGACY_PARENT_TIME,
        reference_time: LEGACY_REFERENCE_TIME,
    };
}

impl Default for FixedClock {
    fn default() -> Self {
        Self::LEGACY
    }
}

impl ClockSource for FixedClock {
    fn host_utc(&self) -> u64 {
        self.host_utc
    }
    fn reference_time(&self) -> u64 {
        self.reference_time
    }
}

/// The host's wall clock, with the reference time counted from creation. Not used by the monitor yet; whether the guest
/// should be handed real time at all is the owner's question W15 of the plan (default: samples only).
#[derive(Clone, Copy, Debug)]
pub struct SystemClock {
    started: Instant,
}

impl SystemClock {
    /// A clock whose reference time starts at zero now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockSource for SystemClock {
    fn host_utc(&self) -> u64 {
        // A host clock before 1970 reads as the epoch rather than failing; ticks saturate instead of wrapping.
        let since = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ticks = u64::try_from(since.as_nanos() / 100).unwrap_or(u64::MAX);
        ticks.saturating_add(UNIX_EPOCH_AS_TICKS)
    }
    fn reference_time(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos() / 100).unwrap_or(u64::MAX)
    }
}

/// One time sample. Layout (the first 22 bytes the monitor sends; field names unconfirmed, U3): parent time +0, reference
/// time +8, flags +16, leap +17, stratum +18, three reserved bytes +19.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeSample {
    /// Host UTC in 100 ns ticks (epoch unconfirmed, U3).
    pub parent_time: u64,
    /// Reference time in 100 ns ticks (unconfirmed, U3).
    pub reference_time: u64,
    /// See [`FLAG_PROBE`], [`FLAG_SYNC`] and [`FLAG_SAMPLE`].
    pub flags: u8,
    /// Leap field; zero in everything observed.
    pub leap: u8,
    /// Stratum field; the monitor has sent 1.
    pub stratum: u8,
}

impl TimeSample {
    /// The sample the inline builder sent: the legacy clocks, flags [`FLAG_SYNC`], leap 0, stratum 1.
    pub const LEGACY: Self = Self {
        parent_time: LEGACY_PARENT_TIME,
        reference_time: LEGACY_REFERENCE_TIME,
        flags: FLAG_SYNC,
        leap: LEGACY_LEAP,
        stratum: LEGACY_STRATUM,
    };

    /// Builds a sample from `clock` with the given flags and the leap and stratum the monitor has always sent.
    #[must_use]
    pub fn from_clock(clock: &impl ClockSource, flags: u8) -> Self {
        Self {
            parent_time: clock.host_utc(),
            reference_time: clock.reference_time(),
            flags,
            leap: LEGACY_LEAP,
            stratum: LEGACY_STRATUM,
        }
    }

    /// True when `flags` has a bit outside [`KNOWN_FLAG_BITS`].
    #[must_use]
    pub const fn has_unknown_flags(&self) -> bool {
        self.flags & !KNOWN_FLAG_BITS != 0
    }

    /// Serialises the 22-byte payload; the three reserved bytes are zero.
    #[must_use]
    pub fn to_payload(&self) -> [u8; PAYLOAD_SIZE] {
        let mut p = [0u8; PAYLOAD_SIZE];
        p[0..8].copy_from_slice(&self.parent_time.to_le_bytes());
        p[8..16].copy_from_slice(&self.reference_time.to_le_bytes());
        p[16] = self.flags;
        p[17] = self.leap;
        p[18] = self.stratum;
        p
    }

    /// Reads a payload. Flag bits this module has no name for are kept, not masked (see [`Self::has_unknown_flags`]).
    ///
    /// # Errors
    /// [`IcError::Truncated`] under [`PAYLOAD_SIZE`] bytes; [`IcError::TooLong`] above [`MAX_PAYLOAD`];
    /// [`IcError::SizeMismatch`] for any other length than [`PAYLOAD_SIZE`]; [`IcError::Invalid`] when a reserved byte is
    /// not zero.
    pub fn from_payload(payload: &[u8]) -> Result<Self, IcError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(IcError::TooLong);
        }
        if payload.len() < PAYLOAD_SIZE {
            return Err(IcError::Truncated);
        }
        if payload.len() != PAYLOAD_SIZE {
            return Err(IcError::SizeMismatch);
        }
        if payload[19..].iter().any(|&b| b != 0) {
            return Err(IcError::Invalid);
        }
        let u64at = |i: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&payload[i..i + 8]);
            u64::from_le_bytes(b)
        };
        Ok(Self {
            parent_time: u64at(0),
            reference_time: u64at(8),
            flags: payload[16],
            leap: payload[17],
            stratum: payload[18],
        })
    }

    /// Whole sample request packet (IC header, then payload) with frame [`FRAME_VERSION`], message [`MESSAGE_VERSION`] and
    /// the request flags, the headers the monitor has sent.
    #[must_use]
    pub fn to_packet(&self, transaction_id: u8) -> Vec<u8> {
        self.to_packet_versions(FRAME_VERSION, MESSAGE_VERSION, transaction_id)
    }

    /// As [`Self::to_packet`] with the versions given (for a guest that negotiated others).
    #[must_use]
    pub fn to_packet_versions(
        &self,
        frame: IcVersion,
        message: IcVersion,
        transaction_id: u8,
    ) -> Vec<u8> {
        let mut header = IcHeader::request(MESSAGE_TYPE, PAYLOAD_SIZE as u16, transaction_id);
        header.frame = frame;
        header.message = message;
        // The payload is 22 bytes and the header says 22, so the only refusals of `write_packet` cannot happen.
        write_packet(&header, &self.to_payload()).unwrap_or_default()
    }
}

/// Builds the sample for `clock` with `flags`. The default clock is [`FixedClock::LEGACY`], which with [`FLAG_SYNC`] gives
/// the bytes of the inline builder.
#[must_use]
pub fn build_sample(clock: &impl ClockSource, flags: u8) -> TimeSample {
    TimeSample::from_clock(clock, flags)
}

/// The negotiation request payload for a time-sync channel: [`OFFERED_FRAME_VERSIONS`] and [`OFFERED_MESSAGE_VERSIONS`].
#[must_use]
pub fn negotiate_payload() -> Vec<u8> {
    // Both lists are non-empty and far under the cap, so `build` cannot refuse.
    negotiate::build(&OFFERED_FRAME_VERSIONS, &OFFERED_MESSAGE_VERSIONS).unwrap_or_default()
}

/// The whole negotiation request packet: type 0, frame 1.0, message 0.0, request flags (the header the monitor has sent).
#[must_use]
pub fn negotiate_packet(transaction_id: u8) -> Vec<u8> {
    let payload = negotiate_payload();
    let mut header = IcHeader::request(
        NEGOTIATE_TYPE,
        u16::try_from(payload.len()).unwrap_or(0),
        transaction_id,
    );
    header.frame = IcVersion::new(1, 0);
    write_packet(&header, &payload).unwrap_or_default()
}

/// Reads the versions a guest's negotiation reply chose: the first framework and first message version, as the monitor
/// reads every IC reply. Both must be among what [`negotiate_payload`] offered.
///
/// # Errors
/// What [`negotiate::parse`] returns; [`IcError::VersionMismatch`] when the reply names a version that was not offered.
pub fn parse_negotiate_reply(payload: &[u8]) -> Result<super::IcVersions, IcError> {
    let (frame, message) = negotiate::parse(payload)?;
    let (Some(&frame), Some(&message)) = (frame.first(), message.first()) else {
        return Err(IcError::Invalid);
    };
    if !OFFERED_FRAME_VERSIONS.contains(&frame) || !OFFERED_MESSAGE_VERSIONS.contains(&message) {
        return Err(IcError::VersionMismatch);
    }
    Ok(super::IcVersions { frame, message })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ic::parse_packet;

    /// The payload bytes the inline builder pushed, written out so a change to the constants fails here.
    fn inline_payload() -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&134_100_000_000_000_000u64.to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&[1, 0, 1, 0, 0, 0]);
        payload
    }

    #[test]
    fn the_default_source_gives_the_inline_builders_bytes() {
        let sample = build_sample(&FixedClock::default(), FLAG_SYNC);
        assert_eq!(sample, TimeSample::LEGACY);
        assert_eq!(sample.to_payload().to_vec(), inline_payload());
    }

    #[test]
    fn the_sample_packet_is_the_request_the_monitor_sent() {
        let packet = TimeSample::LEGACY.to_packet(1);
        let (h, body) = parse_packet(&packet, None).unwrap();
        assert_eq!((h.frame, h.message), (FRAME_VERSION, MESSAGE_VERSION));
        assert_eq!(h.msg_type, 4);
        assert_eq!(h.flags, crate::ic::REQUEST_FLAGS);
        assert_eq!(usize::from(h.payload_size), PAYLOAD_SIZE);
        assert_eq!(body, inline_payload().as_slice());
    }

    #[test]
    fn the_negotiation_packet_offers_the_lists_the_monitor_offered() {
        let packet = negotiate_packet(1);
        let (h, body) = parse_packet(&packet, None).unwrap();
        assert_eq!(
            (h.msg_type, h.frame, h.message),
            (0, IcVersion::new(1, 0), IcVersion::new(0, 0))
        );
        let (frame, message) = negotiate::parse(body).unwrap();
        assert_eq!(frame, OFFERED_FRAME_VERSIONS);
        assert_eq!(message, OFFERED_MESSAGE_VERSIONS);
    }

    #[test]
    fn a_clock_feeds_the_sample() {
        let clock = FixedClock {
            host_utc: 0x0123_4567_89ab_cdef,
            reference_time: 42,
        };
        let s = build_sample(&clock, FLAG_SAMPLE);
        assert_eq!(
            (s.parent_time, s.reference_time, s.flags),
            (0x0123_4567_89ab_cdef, 42, 2)
        );
        assert_eq!(TimeSample::from_payload(&s.to_payload()), Ok(s));
    }

    #[test]
    fn the_system_clock_is_after_2020_in_1601_ticks() {
        let c = SystemClock::new();
        assert!(c.host_utc() > 132_000_000_000_000_000);
        assert!(c.reference_time() < 10_000_000 * 60);
    }

    #[test]
    fn every_payload_length_is_accepted_or_refused_exactly() {
        for n in 0..=4096usize {
            let r = TimeSample::from_payload(&vec![0u8; n]);
            match n {
                PAYLOAD_SIZE => assert!(r.is_ok(), "{n}"),
                0..PAYLOAD_SIZE => assert_eq!(r, Err(IcError::Truncated), "{n}"),
                _ if n > MAX_PAYLOAD => assert_eq!(r, Err(IcError::TooLong), "{n}"),
                _ => assert_eq!(r, Err(IcError::SizeMismatch), "{n}"),
            }
        }
    }

    #[test]
    fn a_nonzero_reserved_byte_is_refused_and_unknown_flags_are_kept() {
        for i in 19..22 {
            let mut p = TimeSample::LEGACY.to_payload();
            p[i] = 1;
            assert_eq!(TimeSample::from_payload(&p), Err(IcError::Invalid), "{i}");
        }
        let mut p = TimeSample::LEGACY.to_payload();
        p[16] = 0x84;
        let s = TimeSample::from_payload(&p).unwrap();
        assert_eq!(s.flags, 0x84);
        assert!(s.has_unknown_flags());
        assert!(!TimeSample::LEGACY.has_unknown_flags());
    }

    #[test]
    fn a_negotiation_reply_must_name_offered_versions() {
        let ok = negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(4, 0)]).unwrap();
        let v = parse_negotiate_reply(&ok).unwrap();
        assert_eq!((v.frame, v.message), (FRAME_VERSION, MESSAGE_VERSION));
        let bad = negotiate::build(&[IcVersion::new(3, 0)], &[IcVersion::new(9, 0)]).unwrap();
        assert_eq!(parse_negotiate_reply(&bad), Err(IcError::VersionMismatch));
        assert_eq!(parse_negotiate_reply(&[0; 3]), Err(IcError::Truncated));
    }
}
