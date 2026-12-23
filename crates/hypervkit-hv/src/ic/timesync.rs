//! Time synchronisation (message type 4): the negotiation request the host sends on a time-sync channel, the 22-byte
//! sample payload, and a `ClockSource` that supplies the two clocks a sample carries.
//!
//! Two profiles ([`IcProfile`]). The plain functions and constants are the **Linux-observed** ones (22-byte sample, flags
//! 1, negotiation header frame 1.0, offers 3.0 and 4.0). The `*_for` functions with [`IcProfile::WindowsShaped`] follow the
//! decompile of the Windows guest's `icsvc.dll` (`docs/ghidra-icsvc-findings.md` sections 3 and 5, "confirmed by
//! decompile"): a 24-byte sample, flags 1 or 2 only (0 is refused), message version 4.0 only, a 24-byte echo reply, a
//! negotiation header of 0.0 and 0.0, and a `ClockSource` that must be supplied (no constant-time default). **No
//! Windows guest has run against any of it.**
//!
//! What is observed and what is not (Linux). The sample layout and the request headers below are exactly the bytes the
//! monitor's inline builder has sent since the first Linux run (`hypervkit-monitor` `services.rs`, `hypervkit-sys`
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

use super::{
    IcError, IcHeader, IcProfile, IcVersion, IcVersions, MAX_PAYLOAD, negotiate, write_packet,
};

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

/// Flags value 0. From memory, "probe". **The Windows guest refuses it**: flags must be 1 or 2, any other value fails the
/// guest's constraint check and the sample is dropped without a reply (confirmed by decompile, findings section 5).
pub const FLAG_PROBE: u8 = 0;
/// Flags bit 0, "sync": a Linux guest answered a request carrying it with status 0. A Windows guest **steps its clock with
/// `SetSystemTime`** on it (confirmed by decompile, findings section 5), which is the owner's question W15.
pub const FLAG_SYNC: u8 = 1;
/// Flags bit 1, "sample": the Windows guest only hands the sample to its time provider unless the difference exceeds its
/// window (confirmed by decompile, findings section 5).
pub const FLAG_SAMPLE: u8 = 2;
/// Payload size of a Windows-shaped sample (and of the guest's echo reply): at least 0x18 bytes, so 24 here (findings
/// section 5).
pub const WINDOWS_PAYLOAD_SIZE: usize = 24;
/// Message versions a Windows-shaped negotiation offers: 4.0 only, the one version the guest lists (findings section 3;
/// an offer of 3.0 alone would get a no-common-version reply).
pub const WINDOWS_OFFERED_MESSAGE_VERSIONS: [IcVersion; 1] = [IcVersion::new(4, 0)];
/// The flag bits this module has a name for. Bits outside it are carried as they are and reported by
/// [`TimeSample::has_unknown_flags`]; whether a guest accepts them is unconfirmed (U3).
pub const KNOWN_FLAG_BITS: u8 = FLAG_SYNC | FLAG_SAMPLE;

/// Ticks of [`ClockSource::host_utc`] between 1601-01-01 and 1970-01-01 (100 ns units). The 1601 epoch of the parent time
/// is confirmed by decompile for Windows (findings section 5: the guest feeds `parent + elapsed` to `FileTimeToSystemTime`).
pub const UNIX_EPOCH_AS_TICKS: u64 = 116_444_736_000_000_000;

/// Parent time the monitor's inline builder sent: a constant, kept as the default so the bytes do not change.
pub const LEGACY_PARENT_TIME: u64 = 134_100_000_000_000_000;
/// Reference time the monitor's inline builder sent.
pub const LEGACY_REFERENCE_TIME: u64 = 0;
/// Leap field the monitor's inline builder sent.
pub const LEGACY_LEAP: u8 = 0;
/// Stratum field the monitor's inline builder sent.
pub const LEGACY_STRATUM: u8 = 1;

/// The two clocks a sample carries. Both are 100 ns tick counts; the epoch of the first is 1601 (confirmed by decompile for
/// Windows, findings section 5) and the second is the hypervisor reference counter.
pub trait ClockSource {
    /// Host UTC as 100 ns ticks since 1601-01-01.
    fn host_utc(&self) -> u64;
    /// The partition reference time in 100 ns ticks. A Windows guest drops a sample whose reference time is **not strictly
    /// less** than its own reference counter (findings section 5; see [`TimeSample::reference_time_is_below`]).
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

/// One time sample. Layout (the first 22 bytes the monitor sends to a Linux guest; the Windows guest requires 24, see
/// [`TimeSample::to_payload_for`]): parent time +0, reference time +8, flags +16, leap +17, stratum +18, reserved +19.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeSample {
    /// Host UTC in 100 ns ticks since 1601 (findings section 5).
    pub parent_time: u64,
    /// Reference time in 100 ns ticks.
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
    pub fn from_clock(clock: &(impl ClockSource + ?Sized), flags: u8) -> Self {
        Self {
            parent_time: clock.host_utc(),
            reference_time: clock.reference_time(),
            flags,
            leap: LEGACY_LEAP,
            stratum: LEGACY_STRATUM,
        }
    }

    /// True when a Windows guest would reject this sample's flags: anything but 1 or 2 (findings section 5).
    #[must_use]
    pub const fn flags_refused_by_windows(&self) -> bool {
        self.flags != FLAG_SYNC && self.flags != FLAG_SAMPLE
    }

    /// True when a Windows guest whose own reference counter reads `guest_reference_now` would take the sample: the guest
    /// requires the sample's reference time to be strictly less than its own (findings section 5).
    #[must_use]
    pub const fn reference_time_is_below(&self, guest_reference_now: u64) -> bool {
        self.reference_time < guest_reference_now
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

    /// Serialises the payload for `profile`: the 22 bytes of [`Self::to_payload`] for [`IcProfile::LinuxObserved`]; for
    /// [`IcProfile::WindowsShaped`] 24 bytes (five reserved bytes at +0x13) and only flags 1 or 2.
    ///
    /// # Errors
    /// [`IcError::Invalid`] for Windows flags other than [`FLAG_SYNC`] and [`FLAG_SAMPLE`], so [`FLAG_PROBE`] is never sent.
    pub fn to_payload_for(&self, profile: IcProfile) -> Result<Vec<u8>, IcError> {
        match profile {
            IcProfile::LinuxObserved => Ok(self.to_payload().to_vec()),
            IcProfile::WindowsShaped => {
                if self.flags_refused_by_windows() {
                    return Err(IcError::Invalid);
                }
                let mut p = vec![0u8; WINDOWS_PAYLOAD_SIZE];
                p[..PAYLOAD_SIZE].copy_from_slice(&self.to_payload());
                Ok(p)
            }
        }
    }

    /// Reads a payload for `profile`. Windows: exactly [`WINDOWS_PAYLOAD_SIZE`] bytes (the echo the guest replies with),
    /// flags 1 or 2, reserved bytes not examined (the guest does not constrain them).
    ///
    /// # Errors
    /// [`IcError::Truncated`], [`IcError::TooLong`] or [`IcError::SizeMismatch`] for the wrong length;
    /// [`IcError::Invalid`] for Windows flags other than 1 or 2.
    pub fn from_payload_for(profile: IcProfile, payload: &[u8]) -> Result<Self, IcError> {
        if profile == IcProfile::LinuxObserved {
            return Self::from_payload(payload);
        }
        if payload.len() > MAX_PAYLOAD {
            return Err(IcError::TooLong);
        }
        if payload.len() < WINDOWS_PAYLOAD_SIZE {
            return Err(IcError::Truncated);
        }
        if payload.len() != WINDOWS_PAYLOAD_SIZE {
            return Err(IcError::SizeMismatch);
        }
        let u64at = |i: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&payload[i..i + 8]);
            u64::from_le_bytes(b)
        };
        let s = Self {
            parent_time: u64at(0),
            reference_time: u64at(8),
            flags: payload[16],
            leap: payload[17],
            stratum: payload[18],
        };
        if s.flags_refused_by_windows() {
            return Err(IcError::Invalid);
        }
        Ok(s)
    }

    /// Whole sample request packet for `profile` carrying the negotiated `versions`.
    ///
    /// # Errors
    /// As [`Self::to_payload_for`]; for Windows [`IcError::VersionMismatch`] when either version is zero or the message
    /// major is below 4 (the guest does nothing and sends no reply below 4, findings section 5).
    pub fn to_packet_for(
        &self,
        profile: IcProfile,
        versions: &IcVersions,
        transaction_id: u8,
    ) -> Result<Vec<u8>, IcError> {
        let payload = self.to_payload_for(profile)?;
        if profile == IcProfile::WindowsShaped
            && (versions.frame == IcVersion::new(0, 0) || versions.message.major < 4)
        {
            return Err(IcError::VersionMismatch);
        }
        let size = u16::try_from(payload.len()).map_err(|_| IcError::TooLong)?;
        let mut header = IcHeader::request(MESSAGE_TYPE, size, transaction_id);
        header.frame = versions.frame;
        header.message = versions.message;
        write_packet(&header, &payload)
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
pub fn build_sample(clock: &(impl ClockSource + ?Sized), flags: u8) -> TimeSample {
    TimeSample::from_clock(clock, flags)
}

/// Builds a Windows-shaped sample from `clock`; there is no default clock, so no constant parent time reaches a Windows
/// guest by accident. `flags` must be [`FLAG_SAMPLE`] or [`FLAG_SYNC`]; [`FLAG_SYNC`] makes the guest **step its clock**
/// (findings section 5) and is refused unless `allow_clock_step` is true, which is the owner's question W15.
///
/// # Errors
/// [`IcError::Invalid`] for flags the guest refuses (0 and anything above 2), or for [`FLAG_SYNC`] without
/// `allow_clock_step`.
pub fn build_windows_sample(
    clock: &(impl ClockSource + ?Sized),
    flags: u8,
    allow_clock_step: bool,
) -> Result<TimeSample, IcError> {
    let s = TimeSample::from_clock(clock, flags);
    if s.flags_refused_by_windows() || (flags == FLAG_SYNC && !allow_clock_step) {
        return Err(IcError::Invalid);
    }
    Ok(s)
}

/// Message versions the host offers for time sync: 1.0, 3.0 and 4.0 (`0x18004c190`; from decompile, no Windows guest run:
/// `docs/ic-host-side-ghidra-2026-12-20.md` section 3). The guest-shaped [`WINDOWS_OFFERED_MESSAGE_VERSIONS`] stays for the
/// guest-shaped tests; a host-driven negotiation offers this list.
pub const HOST_OFFERED_MESSAGE_VERSIONS: [IcVersion; 3] = [
    IcVersion::new(1, 0),
    IcVersion::new(3, 0),
    IcVersion::new(4, 0),
];
/// The host's sample cadence in milliseconds (`WaitForEvent ... 5000`, from decompile, no Windows guest run). A policy
/// value; no codec reads a clock.
pub const HOST_INTERVAL_MS: u64 = 5_000;
/// Payload size of the sample the host sends for negotiated message versions below 4.0 (`0x1c`, from decompile).
pub const BELOW4_PAYLOAD_SIZE: usize = 28;

impl TimeSample {
    /// The 28-byte payload the host sends when the negotiated message version is below 4.0 (`SendSync`, `SendSample` and
    /// `SendProbe`; from decompile, no Windows guest run; the request length was not visible, the 28 is the reply buffer):
    /// parent time at +0, the second clock (the child clock for a sample, `reference_time` here) at +8, a u64 `round_trip`
    /// at +0x10, the flags byte at +0x18 and three zero bytes. Flags are 0 (probe), 1 (sync) or 2 (sample).
    ///
    /// # Errors
    /// [`IcError::Invalid`] for any other flags value.
    pub fn to_payload_below4(&self, round_trip: u64) -> Result<[u8; BELOW4_PAYLOAD_SIZE], IcError> {
        if self.flags > FLAG_SAMPLE {
            return Err(IcError::Invalid);
        }
        let mut p = [0u8; BELOW4_PAYLOAD_SIZE];
        p[0..8].copy_from_slice(&self.parent_time.to_le_bytes());
        p[8..16].copy_from_slice(&self.reference_time.to_le_bytes());
        p[16..24].copy_from_slice(&round_trip.to_le_bytes());
        p[24] = self.flags;
        Ok(p)
    }

    /// Reads a 28-byte payload: the sample and the round-trip field. Leap and stratum are not in this form and read zero.
    ///
    /// # Errors
    /// [`IcError::Truncated`], [`IcError::TooLong`] or [`IcError::SizeMismatch`] for the wrong length;
    /// [`IcError::Invalid`] for flags above 2.
    pub fn from_payload_below4(payload: &[u8]) -> Result<(Self, u64), IcError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(IcError::TooLong);
        }
        if payload.len() < BELOW4_PAYLOAD_SIZE {
            return Err(IcError::Truncated);
        }
        if payload.len() != BELOW4_PAYLOAD_SIZE {
            return Err(IcError::SizeMismatch);
        }
        let u64at = |i: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&payload[i..i + 8]);
            u64::from_le_bytes(b)
        };
        if payload[24] > FLAG_SAMPLE {
            return Err(IcError::Invalid);
        }
        Ok((
            Self {
                parent_time: u64at(0),
                reference_time: u64at(8),
                flags: payload[24],
                leap: 0,
                stratum: 0,
            },
            u64at(16),
        ))
    }

    /// Whole request packet as the **host** builds it for the negotiated `versions` under [`IcProfile::WindowsShaped`]:
    /// the 24-byte form from message 4.0 on, the 28-byte form ([`Self::to_payload_below4`], round trip 0) below. Linux is
    /// [`Self::to_packet_for`] unchanged.
    ///
    /// # Errors
    /// As [`Self::to_packet_for`] and [`Self::to_payload_below4`]; [`IcError::VersionMismatch`] when either negotiated
    /// version is zero.
    pub fn to_packet_host(
        &self,
        profile: IcProfile,
        versions: &IcVersions,
        transaction_id: u8,
    ) -> Result<Vec<u8>, IcError> {
        if profile == IcProfile::LinuxObserved || versions.message.major >= 4 {
            return self.to_packet_for(profile, versions, transaction_id);
        }
        if versions.frame == IcVersion::new(0, 0) || versions.message == IcVersion::new(0, 0) {
            return Err(IcError::VersionMismatch);
        }
        let payload = self.to_payload_below4(0)?;
        let mut header =
            IcHeader::request(MESSAGE_TYPE, BELOW4_PAYLOAD_SIZE as u16, transaction_id);
        header.frame = versions.frame;
        header.message = versions.message;
        write_packet(&header, &payload)
    }
}

/// The message versions a negotiation request of `profile` offers.
#[must_use]
pub const fn offered_message_versions(profile: IcProfile) -> &'static [IcVersion] {
    match profile {
        IcProfile::LinuxObserved => &OFFERED_MESSAGE_VERSIONS,
        IcProfile::WindowsShaped => &WINDOWS_OFFERED_MESSAGE_VERSIONS,
    }
}

/// The negotiation request payload for a time-sync channel: [`OFFERED_FRAME_VERSIONS`] and [`OFFERED_MESSAGE_VERSIONS`].
#[must_use]
pub fn negotiate_payload() -> Vec<u8> {
    negotiate_payload_for(IcProfile::LinuxObserved)
}

/// The negotiation request payload of `profile`.
#[must_use]
pub fn negotiate_payload_for(profile: IcProfile) -> Vec<u8> {
    // Both lists are non-empty and far under the cap, so `build` cannot refuse.
    negotiate::build(&OFFERED_FRAME_VERSIONS, offered_message_versions(profile)).unwrap_or_default()
}

/// The whole negotiation request packet: type 0, frame 1.0, message 0.0, request flags (the header the monitor has sent).
#[must_use]
pub fn negotiate_packet(transaction_id: u8) -> Vec<u8> {
    negotiate_packet_for(IcProfile::LinuxObserved, transaction_id)
}

/// The whole negotiation request packet of `profile`; the header versions are [`IcProfile::negotiate_header_versions`]
/// (frame 1.0 for Linux as observed, 0.0 and 0.0 for Windows as the guest requires).
#[must_use]
pub fn negotiate_packet_for(profile: IcProfile, transaction_id: u8) -> Vec<u8> {
    negotiate::request_packet(
        profile,
        &OFFERED_FRAME_VERSIONS,
        offered_message_versions(profile),
        transaction_id,
    )
    .unwrap_or_default()
}

/// Reads the versions a guest's negotiation reply chose: the first framework and first message version, as the monitor
/// reads every IC reply. Both must be among what [`negotiate_payload`] offered.
///
/// # Errors
/// What [`negotiate::parse_reply`] returns ([`IcError::NoCommonVersion`] for the guest's zero-count refusal);
/// [`IcError::VersionMismatch`] when the reply names a version that was not offered.
pub fn parse_negotiate_reply(payload: &[u8]) -> Result<super::IcVersions, IcError> {
    parse_negotiate_reply_for(IcProfile::LinuxObserved, payload)
}

/// As [`parse_negotiate_reply`], checking against the lists `profile` offers.
///
/// # Errors
/// As [`parse_negotiate_reply`].
pub fn parse_negotiate_reply_for(
    profile: IcProfile,
    payload: &[u8],
) -> Result<super::IcVersions, IcError> {
    let (frame, message) = negotiate::parse_reply(payload)?;
    let (Some(&frame), Some(&message)) = (frame.first(), message.first()) else {
        return Err(IcError::Invalid);
    };
    if !OFFERED_FRAME_VERSIONS.contains(&frame)
        || !offered_message_versions(profile).contains(&message)
    {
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
