//! The messages of the synthetic HID and keyboard channels (`docs/ghidra-synthvideo-input-findings.md` sections 4 and 5).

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

/// The `{type, payload length}` header of a HID message.
#[must_use]
pub fn hid_header(kind: u32, payload_len: usize) -> Vec<u8> {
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
/// Never for the descriptors the host builds; a longer report descriptor is clipped to [`MAX_DESCRIPTOR_LEN`].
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
#[must_use]
pub fn input_report_message(report: &[u8]) -> Vec<u8> {
    let mut p = hid_header(hid_msg::INPUT_REPORT, report.len());
    p.extend_from_slice(report);
    p
}

/// The keyboard protocol response: `{2, accepted}`.
#[must_use]
pub fn kbd_protocol_response(accepted: bool) -> Vec<u8> {
    let mut p = kbd_msg::PROTOCOL_RESPONSE.to_le_bytes().to_vec();
    p.extend_from_slice(&u32::from(accepted).to_le_bytes());
    p
}

/// The key event message: `{3, make code, 0, info}`.
#[must_use]
pub fn key_event_message(make_code: u16, info: KeyInfo) -> Vec<u8> {
    let mut p = Vec::with_capacity(12);
    p.extend_from_slice(&kbd_msg::KEY_EVENT.to_le_bytes());
    p.extend_from_slice(&make_code.to_le_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&info.bits().to_le_bytes());
    p
}
