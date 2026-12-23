/// `INITIALIZE` request.
pub const INIT: u32 = 2;
/// `INITIALIZE_C`.
pub const INIT_C: u32 = 0x8000_0002;
/// `HALT`.
pub const HALT: u32 = 3;
/// `QUERY` request.
pub const QUERY: u32 = 4;
/// `RESET` request (12 bytes). Answered only under `NetProfile::WindowsShaped` (in `hypervkit-netvsp`).
pub const RESET: u32 = 6;
/// `RESET_C` (16 bytes: type, length, status, addressing-reset). **Inferred**, no guest code for it was read.
pub const RESET_C: u32 = 0x8000_0006;
/// `KEEPALIVE` request (12 bytes).
pub const KEEPALIVE: u32 = 8;
/// `KEEPALIVE_C` (16 bytes: type, length, request id, status).
pub const KEEPALIVE_C: u32 = 0x8000_0008;
/// `INDICATE_STATUS`, host to guest (from byte 8: status, status buffer length, status buffer offset). Sent only under
/// `NetProfile::WindowsShaped` (in `hypervkit-netvsp`), for a change of the media state
/// (`docs/ghidra-netvsc-datapath-findings.md` I1).
pub const INDICATE: u32 = 7;
/// Status of a media-connect indication (`NDIS_STATUS_MEDIA_CONNECT`, the number read from the decompile, the NDIS name
/// from memory).
pub const STATUS_MEDIA_CONNECT: u32 = 0x4001_000b;
/// Status of a media-disconnect indication (`NDIS_STATUS_MEDIA_DISCONNECT`, as above).
pub const STATUS_MEDIA_DISCONNECT: u32 = 0x4001_000c;
/// Direct-OID request (type 9, the layout of `QUERY`), from `docs/ghidra-netvsc-findings.md` section 3.4.
pub const DIRECT_OID: u32 = 9;
/// Its answer (the layout of `QUERY_C`).
pub const DIRECT_OID_C: u32 = 0x8000_0009;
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
/// Supported OID list (the first query a Windows guest sends).
pub const OID_SUPPORTED_LIST: u32 = 0x0001_0101;
/// Current MAC address (a Windows guest requires it as well as the permanent one).
pub const OID_CURRENT_MAC: u32 = 0x0101_0102;
/// Multicast address list.
pub const OID_MULTICAST_LIST: u32 = 0x0101_0103;
