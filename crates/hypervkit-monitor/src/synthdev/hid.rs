//! The synthetic input devices as pure host-side responders: [`SynthHid`] for the HID class
//! `CFA8B69E-5B4A-4cc0-B98B-8BA1A1F3F95A` (`VMBusHID.sys`, protocol 2.0) and [`SynthKeyboard`] for the keyboard class
//! `f912ad6d-2b17-48ea-bd65-f927a61c7684` (`hyperkbd.sys`, protocol 1.0). Layouts are those of
//! `docs/ghidra-synthvideo-input-findings.md` sections 4 and 5; what they do not settle is marked **unconfirmed**.
//!
//! # HID framing (section 5)
//!
//! `{u32 type, u32 size}` where `size` is the payload **after** the header (the opposite of the video protocol). The
//! guest reads at most 0x240 bytes per message, so [`MAX_MESSAGE_LEN`] bounds both directions.
//!
//! | Type | Direction | Bytes |
//! |---|---|---|
//! | 0 protocol request | guest | `{0, 4, u32 version}`; 2.0 is `0x0002_0000` |
//! | 1 protocol response | host, a completion | `{1, 5, u32 version requested, u8 approved}` |
//! | 2 device info | host, in-band, after an approval | `{2, 0x20 + 9 + descriptor length}`, the 32 info bytes, the 9-byte HID descriptor, the report descriptor |
//! | 3 device info ack | guest | `{3, 1, u8 0}` |
//! | 4 input report | host, in-band | `{4, report length}` then the raw report |
//!
//! The 32 info bytes at +8 are `u32 size (32)`, `u16 vendor`, `u16 product`, `u16 version` and 22 reserved zero bytes.
//! The findings read five words of this block into the HID attributes (vendor, product, version at object offsets 0x8c,
//! 0x8e, 0x90) and place the HID descriptor at +0x28, which fixes the block at 32 bytes; the **order and widths of the
//! fields inside it are unconfirmed** (they follow the Linux `struct hv_input_dev_info` *(memory)*). The 9-byte HID
//! class descriptor is `{9, 0x21, bcdHID 0x0111, country 0, 1, 0x22, u16 report descriptor length}`; the findings fix
//! only that the report descriptor length is the `u16` at descriptor + 7.
//!
//! Sequence: request, then the response and the device info together (the guest waits for each), then the guest's
//! ack, after which [`SynthHid::input_report`] is allowed. An ack before a device info was sent, and any report before
//! the ack, are refused. A second request starts over.
//!
//! # Descriptors
//!
//! [`KEYBOARD_DESCRIPTOR`] (63 bytes) and [`POINTER_DESCRIPTOR`] are designed here, not observed: the real host's were
//! not seen (open item U-I1). The keyboard is the boot-protocol keyboard (modifier byte, reserved byte, five LEDs, six
//! key codes: an 8-byte report). The pointer is an absolute pointer: three buttons, a 16-bit X and Y in 0 to 0x7fff
//! and a signed 8-bit relative wheel: a 6-byte report `{buttons, x lo, x hi, y lo, y hi, wheel}`. Each is at most 128
//! bytes and is walked by the tests.
//!
//! # Keyboard channel (section 4)
//!
//! No size field: the guest's request is `{u32 1, u32 version 0x0001_0000}` (8 bytes) and the response `{u32 2, u32
//! status}`, bit 0 of the status meaning accepted. A key event is `{u32 3, u16 make code, u16 0, u32 info}` (12
//! bytes; the pad is **unconfirmed**) with the info bits 0 unicode, 1 break, 2 E0, 3 E1. The guest's LED message
//! `{u32 4, u16 flags, u16 0}` goes through the guest's synchronous request; what the guest waits for after it is not
//! read, so it is answered with an empty completion only when one was requested (**unconfirmed**).

use hypervkit_vmbus::probe::{ProbeResponder, Reply};
use hypervkit_vmbus_protocol::packet::Packet;

use super::{bump, completion, guest_waits, inband_payload, u16_at, u32_at, unsolicited};

/// HID protocol 2.0, `(major << 16) | minor` (findings 5).
pub const HID_PROTOCOL_VERSION: u32 = 0x0002_0000;
/// Keyboard protocol 1.0 (findings 4).
pub const KBD_PROTOCOL_VERSION: u32 = 0x0001_0000;
/// The guest's read buffer: the longest message either way (findings 5).
pub const MAX_MESSAGE_LEN: usize = 0x240;
/// The longest report descriptor the host builds.
pub const MAX_DESCRIPTOR_LEN: usize = 128;
/// The longest input report that fits a message.
pub const MAX_REPORT_LEN: usize = MAX_MESSAGE_LEN - 8;
/// The size of the info block of a device info message.
pub const INFO_BLOCK_LEN: usize = 32;

/// HID message types (findings 5).
pub mod hid_msg {
    /// Guest: protocol request.
    pub const PROTOCOL_REQUEST: u32 = 0;
    /// Host: protocol response.
    pub const PROTOCOL_RESPONSE: u32 = 1;
    /// Host: device info.
    pub const DEVICE_INFO: u32 = 2;
    /// Guest: device info ack.
    pub const DEVICE_INFO_ACK: u32 = 3;
    /// Host: input report.
    pub const INPUT_REPORT: u32 = 4;
}

/// Keyboard message types (findings 4).
pub mod kbd_msg {
    /// Guest: protocol request.
    pub const PROTOCOL_REQUEST: u32 = 1;
    /// Host: protocol response.
    pub const PROTOCOL_RESPONSE: u32 = 2;
    /// Host: key event.
    pub const KEY_EVENT: u32 = 3;
    /// Guest: LED state.
    pub const LED: u32 = 4;
}

/// A boot-protocol keyboard: modifiers (8 bits), a reserved byte, 5 LEDs and 3 pad bits (output), 6 key codes. The
/// input report is 8 bytes. Designed here; valid HID short items.
pub const KEYBOARD_DESCRIPTOR: [u8; 63] = [
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x06, // Usage (Keyboard)
    0xa1, 0x01, // Collection (Application)
    0x05, 0x07, //   Usage Page (Keyboard)
    0x19, 0xe0, //   Usage Minimum (Left Control)
    0x29, 0xe7, //   Usage Maximum (Right GUI)
    0x15, 0x00, //   Logical Minimum (0)
    0x25, 0x01, //   Logical Maximum (1)
    0x75, 0x01, //   Report Size (1)
    0x95, 0x08, //   Report Count (8)
    0x81, 0x02, //   Input (Data, Variable, Absolute): modifiers
    0x95, 0x01, //   Report Count (1)
    0x75, 0x08, //   Report Size (8)
    0x81, 0x01, //   Input (Constant): reserved byte
    0x95, 0x05, //   Report Count (5)
    0x75, 0x01, //   Report Size (1)
    0x05, 0x08, //   Usage Page (LEDs)
    0x19, 0x01, //   Usage Minimum (Num Lock)
    0x29, 0x05, //   Usage Maximum (Kana)
    0x91, 0x02, //   Output (Data, Variable, Absolute): LEDs
    0x95, 0x01, //   Report Count (1)
    0x75, 0x03, //   Report Size (3)
    0x91, 0x01, //   Output (Constant): LED padding
    0x95, 0x06, //   Report Count (6)
    0x75, 0x08, //   Report Size (8)
    0x15, 0x00, //   Logical Minimum (0)
    0x25, 0x65, //   Logical Maximum (101)
    0x05, 0x07, //   Usage Page (Keyboard)
    0x19, 0x00, //   Usage Minimum (0)
    0x29, 0x65, //   Usage Maximum (101)
    0x81, 0x00, //   Input (Data, Array): key codes
    0xc0, // End Collection
];

/// The length of the keyboard input report.
pub const KEYBOARD_REPORT_LEN: usize = 8;

/// An absolute pointer: three buttons and 5 pad bits, X and Y of 16 bits in 0 to 0x7fff, a relative 8-bit wheel. The
/// input report is 6 bytes. Designed here; valid HID short items.
pub const POINTER_DESCRIPTOR: [u8; 63] = [
    0x05, 0x01, // Usage Page (Generic Desktop)
    0x09, 0x02, // Usage (Mouse)
    0xa1, 0x01, // Collection (Application)
    0x09, 0x01, //   Usage (Pointer)
    0xa1, 0x00, //   Collection (Physical)
    0x05, 0x09, //     Usage Page (Button)
    0x19, 0x01, //     Usage Minimum (1)
    0x29, 0x03, //     Usage Maximum (3)
    0x15, 0x00, //     Logical Minimum (0)
    0x25, 0x01, //     Logical Maximum (1)
    0x95, 0x03, //     Report Count (3)
    0x75, 0x01, //     Report Size (1)
    0x81, 0x02, //     Input (Data, Variable, Absolute): buttons
    0x95, 0x01, //     Report Count (1)
    0x75, 0x05, //     Report Size (5)
    0x81, 0x01, //     Input (Constant): padding
    0x05, 0x01, //     Usage Page (Generic Desktop)
    0x09, 0x30, //     Usage (X)
    0x09, 0x31, //     Usage (Y)
    0x15, 0x00, //     Logical Minimum (0)
    0x26, 0xff, 0x7f, //     Logical Maximum (32767)
    0x75, 0x10, //     Report Size (16)
    0x95, 0x02, //     Report Count (2)
    0x81, 0x02, //     Input (Data, Variable, Absolute): X, Y
    0x09, 0x38, //     Usage (Wheel)
    0x15, 0x81, //     Logical Minimum (-127)
    0x25, 0x7f, //     Logical Maximum (127)
    0x75, 0x08, //     Report Size (8)
    0x95, 0x01, //     Report Count (1)
    0x81, 0x06, //     Input (Data, Variable, Relative): wheel
    0xc0, //   End Collection
    0xc0, // End Collection
];

/// The length of the pointer input report.
pub const POINTER_REPORT_LEN: usize = 6;

/// The largest absolute coordinate of [`POINTER_DESCRIPTOR`].
pub const POINTER_MAX: u16 = 0x7fff;

/// The keyboard input report: modifier bits, a zero byte, six key codes.
#[must_use]
pub fn keyboard_report(modifiers: u8, keys: [u8; 6]) -> [u8; KEYBOARD_REPORT_LEN] {
    let mut r = [0u8; KEYBOARD_REPORT_LEN];
    r[0] = modifiers;
    r[2..].copy_from_slice(&keys);
    r
}

/// The pointer input report: three button bits, X and Y (clamped to [`POINTER_MAX`]) and the wheel.
#[must_use]
pub fn pointer_report(buttons: u8, x: u16, y: u16, wheel: i8) -> [u8; POINTER_REPORT_LEN] {
    let mut r = [0u8; POINTER_REPORT_LEN];
    r[0] = buttons & 7;
    r[1..3].copy_from_slice(&x.min(POINTER_MAX).to_le_bytes());
    r[3..5].copy_from_slice(&y.min(POINTER_MAX).to_le_bytes());
    r[5] = wheel.to_le_bytes()[0];
    r
}

/// Which device a [`SynthHid`] presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidKind {
    /// [`KEYBOARD_DESCRIPTOR`].
    Keyboard,
    /// [`POINTER_DESCRIPTOR`].
    Pointer,
}

impl HidKind {
    /// The report descriptor.
    #[must_use]
    pub fn descriptor(self) -> &'static [u8] {
        match self {
            Self::Keyboard => &KEYBOARD_DESCRIPTOR,
            Self::Pointer => &POINTER_DESCRIPTOR,
        }
    }

    /// The length of its input report.
    #[must_use]
    pub fn report_len(self) -> usize {
        match self {
            Self::Keyboard => KEYBOARD_REPORT_LEN,
            Self::Pointer => POINTER_REPORT_LEN,
        }
    }
}

/// The identifiers of the device info message. The values are chosen here (**unconfirmed**; the real host's were not
/// seen).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidIds {
    /// Vendor id.
    pub vendor: u16,
    /// Product id.
    pub product: u16,
    /// Version.
    pub version: u16,
}

impl Default for HidIds {
    fn default() -> Self {
        Self {
            vendor: 0x045e,
            product: 0x0621,
            version: 0x0001,
        }
    }
}

/// Why an input report or key event was not built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputError {
    /// The guest has not completed the handshake.
    NotReady,
    /// The report is not the length of the descriptor's report, or does not fit a message.
    ReportLength,
}

/// Counters of [`SynthHid`] and [`SynthKeyboard`]. Every packet is exactly one of a reply, processed silently, or
/// dropped: `replies() + silent + dropped() == packets`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputStats {
    /// Packets seen.
    pub packets: u64,
    /// Protocol requests approved.
    pub protocol_accepted: u64,
    /// Protocol requests refused (answered with a refusal).
    pub protocol_refused: u64,
    /// Empty completions for an LED message the guest asked to be answered (keyboard).
    pub fire_and_forget_acked: u64,
    /// Device info acks, and LED messages, processed with no reply.
    pub silent: u64,
    /// Packets that were not in-band.
    pub dropped_kind: u64,
    /// Messages whose size or layout is wrong for their type.
    pub dropped_malformed: u64,
    /// Messages of a type the guest does not send.
    pub dropped_unknown_type: u64,
    /// Requests sent without a completion request or with transaction id 0.
    pub dropped_no_completion: u64,
    /// Messages out of sequence.
    pub dropped_gated: u64,
    /// Input reports or key events built. Not part of the packet sum.
    pub reports_sent: u64,
    /// Input reports or key events refused by [`InputError`]. Not part of the packet sum.
    pub reports_refused: u64,
}

impl InputStats {
    /// Packets answered with a reply.
    #[must_use]
    pub fn replies(&self) -> u64 {
        self.protocol_accepted
            .saturating_add(self.protocol_refused)
            .saturating_add(self.fire_and_forget_acked)
    }

    /// Packets dropped for any reason.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped_kind
            .saturating_add(self.dropped_malformed)
            .saturating_add(self.dropped_unknown_type)
            .saturating_add(self.dropped_no_completion)
            .saturating_add(self.dropped_gated)
    }
}

fn hid_header(kind: u32, payload_len: usize) -> Vec<u8> {
    let mut p = Vec::with_capacity(MAX_MESSAGE_LEN);
    p.extend_from_slice(&kind.to_le_bytes());
    p.extend_from_slice(&u32::try_from(payload_len).unwrap_or(u32::MAX).to_le_bytes());
    p
}

/// The protocol response message (type 1, size 5).
#[must_use]
pub fn hid_protocol_response(requested: u32, approved: bool) -> Vec<u8> {
    let mut p = hid_header(hid_msg::PROTOCOL_RESPONSE, 5);
    p.extend_from_slice(&requested.to_le_bytes());
    p.push(u8::from(approved));
    p
}

/// The device info message (type 2): the 32-byte info block, the 9-byte HID descriptor, the report descriptor.
///
/// # Panics
/// Never for a [`HidKind`] descriptor; a longer report descriptor is clipped to [`MAX_DESCRIPTOR_LEN`].
#[must_use]
pub fn hid_device_info(ids: HidIds, report_descriptor: &[u8]) -> Vec<u8> {
    let d = &report_descriptor[..report_descriptor.len().min(MAX_DESCRIPTOR_LEN)];
    let mut p = hid_header(hid_msg::DEVICE_INFO, INFO_BLOCK_LEN + 9 + d.len());
    p.extend_from_slice(&u32::try_from(INFO_BLOCK_LEN).unwrap_or(0).to_le_bytes());
    p.extend_from_slice(&ids.vendor.to_le_bytes());
    p.extend_from_slice(&ids.product.to_le_bytes());
    p.extend_from_slice(&ids.version.to_le_bytes());
    p.resize(8 + INFO_BLOCK_LEN, 0);
    let len = u16::try_from(d.len()).unwrap_or(0).to_le_bytes();
    p.extend_from_slice(&[9, 0x21, 0x11, 0x01, 0, 1, 0x22, len[0], len[1]]);
    p.extend_from_slice(d);
    p
}

/// The input report message (type 4): `{4, report length}` and the report.
///
/// # Errors
/// [`InputError::ReportLength`] for an empty report or one that does not fit [`MAX_MESSAGE_LEN`].
pub fn hid_input_report(report: &[u8]) -> Result<Reply, InputError> {
    if report.is_empty() || report.len() > MAX_REPORT_LEN {
        return Err(InputError::ReportLength);
    }
    let mut p = hid_header(hid_msg::INPUT_REPORT, report.len());
    p.extend_from_slice(report);
    Ok(unsolicited(p))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HidState {
    Idle,
    InfoSent,
    Ready,
}

/// The synthetic HID responder (protocol 2.0). See the module notes.
#[derive(Debug)]
pub struct SynthHid {
    kind: HidKind,
    ids: HidIds,
    state: HidState,
    stats: InputStats,
}

impl SynthHid {
    /// A responder presenting `kind`.
    #[must_use]
    pub fn new(kind: HidKind, ids: HidIds) -> Self {
        Self {
            kind,
            ids,
            state: HidState::Idle,
            stats: InputStats::default(),
        }
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> InputStats {
        self.stats
    }

    /// Whether the guest acknowledged the device info.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.state == HidState::Ready
    }

    /// The input report message for `report`, once the handshake is complete.
    ///
    /// # Errors
    /// [`InputError::NotReady`] before the guest's ack; [`InputError::ReportLength`] unless `report` is exactly the
    /// descriptor's report length.
    pub fn input_report(&mut self, report: &[u8]) -> Result<Reply, InputError> {
        let built = if self.state != HidState::Ready {
            Err(InputError::NotReady)
        } else if report.len() != self.kind.report_len() {
            Err(InputError::ReportLength)
        } else {
            hid_input_report(report)
        };
        match &built {
            Ok(_) => bump(&mut self.stats.reports_sent),
            Err(_) => bump(&mut self.stats.reports_refused),
        }
        built
    }

    fn handle(&mut self, packet: &Packet) -> Vec<Reply> {
        bump(&mut self.stats.packets);
        let Some(raw) = inband_payload(packet) else {
            bump(&mut self.stats.dropped_kind);
            return Vec::new();
        };
        let (Some(kind), Some(size)) = (u32_at(raw, 0), u32_at(raw, 4)) else {
            bump(&mut self.stats.dropped_malformed);
            return Vec::new();
        };
        // The size excludes the header; the packet pads the message to 8 bytes.
        let total = usize::try_from(size)
            .ok()
            .and_then(|s| s.checked_add(8))
            .filter(|&t| t <= MAX_MESSAGE_LEN && t <= raw.len() && raw.len() - t < 8);
        let Some(total) = total else {
            bump(&mut self.stats.dropped_malformed);
            return Vec::new();
        };
        let m = &raw[..total];
        match kind {
            hid_msg::PROTOCOL_REQUEST => {
                if total != 0xc {
                    bump(&mut self.stats.dropped_malformed);
                    return Vec::new();
                }
                if !guest_waits(packet) {
                    bump(&mut self.stats.dropped_no_completion);
                    return Vec::new();
                }
                let requested = u32_at(m, 8).unwrap_or(0);
                if requested != HID_PROTOCOL_VERSION {
                    bump(&mut self.stats.protocol_refused);
                    return vec![completion(packet, hid_protocol_response(requested, false))];
                }
                bump(&mut self.stats.protocol_accepted);
                self.state = HidState::InfoSent;
                vec![
                    completion(packet, hid_protocol_response(requested, true)),
                    unsolicited(hid_device_info(self.ids, self.kind.descriptor())),
                ]
            }
            hid_msg::DEVICE_INFO_ACK => {
                if total != 9 {
                    bump(&mut self.stats.dropped_malformed);
                } else if self.state == HidState::Idle {
                    bump(&mut self.stats.dropped_gated);
                } else {
                    self.state = HidState::Ready;
                    bump(&mut self.stats.silent);
                }
                Vec::new()
            }
            _ => {
                bump(&mut self.stats.dropped_unknown_type);
                Vec::new()
            }
        }
    }
}

impl ProbeResponder for SynthHid {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        self.handle(packet)
    }
}

/// The key event message: `{3, make code, 0, info}`.
#[must_use]
pub fn key_event(make_code: u16, info: KeyInfo) -> Reply {
    let mut p = Vec::with_capacity(12);
    p.extend_from_slice(&kbd_msg::KEY_EVENT.to_le_bytes());
    p.extend_from_slice(&make_code.to_le_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&info.bits().to_le_bytes());
    unsolicited(p)
}

/// The info bits of a key event (findings 4).
#[allow(clippy::struct_excessive_bools)] // the wire carries these four flags
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyInfo {
    /// Bit 0: the code is Unicode.
    pub unicode: bool,
    /// Bit 1: a key release.
    pub release: bool,
    /// Bit 2: E0 prefix.
    pub e0: bool,
    /// Bit 3: E1 prefix.
    pub e1: bool,
}

impl KeyInfo {
    /// The info word.
    #[must_use]
    pub fn bits(self) -> u32 {
        u32::from(self.unicode)
            | u32::from(self.release) << 1
            | u32::from(self.e0) << 2
            | u32::from(self.e1) << 3
    }
}

/// The synthetic keyboard responder (protocol 1.0). See the module notes.
#[derive(Debug, Default)]
pub struct SynthKeyboard {
    negotiated: bool,
    leds: Option<u16>,
    stats: InputStats,
}

impl SynthKeyboard {
    /// A responder with no session.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> InputStats {
        self.stats
    }

    /// Whether protocol 1.0 was accepted.
    #[must_use]
    pub fn negotiated(&self) -> bool {
        self.negotiated
    }

    /// The indicator flags of the guest's last LED message.
    #[must_use]
    pub fn leds(&self) -> Option<u16> {
        self.leds
    }

    /// A key event, once the protocol was accepted.
    ///
    /// # Errors
    /// [`InputError::NotReady`] before the protocol is accepted.
    pub fn key_event(&mut self, make_code: u16, info: KeyInfo) -> Result<Reply, InputError> {
        if !self.negotiated {
            bump(&mut self.stats.reports_refused);
            return Err(InputError::NotReady);
        }
        bump(&mut self.stats.reports_sent);
        Ok(key_event(make_code, info))
    }

    fn handle(&mut self, packet: &Packet) -> Vec<Reply> {
        bump(&mut self.stats.packets);
        let Some(raw) = inband_payload(packet) else {
            bump(&mut self.stats.dropped_kind);
            return Vec::new();
        };
        let Some(kind) = u32_at(raw, 0) else {
            bump(&mut self.stats.dropped_malformed);
            return Vec::new();
        };
        // Both guest messages are 8 bytes, padded by the packet to 8.
        if !matches!(kind, kbd_msg::PROTOCOL_REQUEST | kbd_msg::LED) {
            bump(&mut self.stats.dropped_unknown_type);
            return Vec::new();
        }
        if raw.len() != 8 {
            bump(&mut self.stats.dropped_malformed);
            return Vec::new();
        }
        if kind == kbd_msg::PROTOCOL_REQUEST {
            if !guest_waits(packet) {
                bump(&mut self.stats.dropped_no_completion);
                return Vec::new();
            }
            let accepted = u32_at(raw, 4) == Some(KBD_PROTOCOL_VERSION);
            let mut p = kbd_msg::PROTOCOL_RESPONSE.to_le_bytes().to_vec();
            p.extend_from_slice(&u32::from(accepted).to_le_bytes());
            if accepted {
                self.negotiated = true;
                self.leds = None;
                bump(&mut self.stats.protocol_accepted);
            } else {
                bump(&mut self.stats.protocol_refused);
            }
            return vec![completion(packet, p)];
        }
        if !self.negotiated {
            bump(&mut self.stats.dropped_gated);
            return Vec::new();
        }
        self.leds = u16_at(raw, 4);
        if guest_waits(packet) {
            bump(&mut self.stats.fire_and_forget_acked);
            return vec![completion(packet, Vec::new())];
        }
        bump(&mut self.stats.silent);
        Vec::new()
    }
}

impl ProbeResponder for SynthKeyboard {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        self.handle(packet)
    }
}
