//! What a guest of the synthetic display and input channels shares with the host: the class GUIDs and the message
//! layouts. It names no other module (`tests/layer_check.rs`).

use hypervkit_vmbus_protocol::guid::guid;

pub mod hid;
pub mod video;

/// The class GUID of the synthetic video channel: `da0a7802-e377-4aac-8e77-0558eb1073f8`
/// (`docs/ghidra-synthvideo-input-findings.md`).
pub const VIDEO_CLASS: [u8; 16] = guid(
    0xda0a_7802,
    0xe377,
    0x4aac,
    [0x8e, 0x77, 0x05, 0x58, 0xeb, 0x10, 0x73, 0xf8],
);
/// The class GUID of the synthetic HID channel: `cfa8b69e-5b4a-4cc0-b98b-8ba1a1f3f95a`.
pub const HID_CLASS: [u8; 16] = guid(
    0xcfa8_b69e,
    0x5b4a,
    0x4cc0,
    [0xb9, 0x8b, 0x8b, 0xa1, 0xa1, 0xf3, 0xf9, 0x5a],
);
/// The class GUID of the synthetic keyboard channel: `f912ad6d-2b17-48ea-bd65-f927a61c7684`.
pub const KEYBOARD_CLASS: [u8; 16] = guid(
    0xf912_ad6d,
    0x2b17,
    0x48ea,
    [0xbd, 0x65, 0xf9, 0x27, 0xa6, 0x1c, 0x76, 0x84],
);
