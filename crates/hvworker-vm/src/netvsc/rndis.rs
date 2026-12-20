/// `INITIALIZE` request.
pub const INIT: u32 = 2;
/// `INITIALIZE_C`.
pub const INIT_C: u32 = 0x8000_0002;
/// `HALT`.
pub const HALT: u32 = 3;
/// `QUERY` request.
pub const QUERY: u32 = 4;
/// `QUERY_C`.
pub const QUERY_C: u32 = 0x8000_0004;
/// `SET` request.
pub const SET: u32 = 5;
/// `SET_C`.
pub const SET_C: u32 = 0x8000_0005;
/// Frame size (maximum frame size).
pub const OID_FRAME_SIZE: u32 = 0x0001_0106;
/// Link speed.
pub const OID_LINK_SPEED: u32 = 0x0001_0107;
/// Packet filter (set at interface up).
pub const OID_PACKET_FILTER: u32 = 0x0001_010e;
/// Media connect state.
pub const OID_MEDIA_CONNECT: u32 = 0x0001_0114;
/// Permanent MAC address.
pub const OID_PERMANENT_MAC: u32 = 0x0101_0101;
/// Offload capabilities.
pub const OID_OFFLOAD_CAPS: u32 = 0xfc01_020d;
/// Offload parameters (set).
pub const OID_OFFLOAD_PARAMS: u32 = 0xfc01_020c;
