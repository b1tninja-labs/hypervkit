/// `INIT`.
pub const INIT: u32 = 1;
/// `INIT_COMPLETE`.
pub const INIT_COMPLETE: u32 = 2;
/// `SEND_NDIS_VER`.
pub const SEND_NDIS_VER: u32 = 0x64;
/// `SEND_RECV_BUF`.
pub const SEND_RECV_BUF: u32 = 0x65;
/// `SEND_RECV_BUF_COMPLETE`.
pub const SEND_RECV_BUF_COMPLETE: u32 = 0x66;
/// `SEND_SEND_BUF`.
pub const SEND_SEND_BUF: u32 = 0x68;
/// `SEND_SEND_BUF_COMPLETE`.
pub const SEND_SEND_BUF_COMPLETE: u32 = 0x69;
/// `SEND_NDIS_CONFIG`.
pub const SEND_NDIS_CONFIG: u32 = 0x7d;
/// `REVOKE_RECV_BUF` (guest to host, on teardown; layout not read, **unconfirmed**).
pub const REVOKE_RECV_BUF: u32 = 0x67;
/// `REVOKE_SEND_BUF` (guest to host, on teardown; layout not read, **unconfirmed**).
pub const REVOKE_SEND_BUF: u32 = 0x6a;
/// `SEND_RNDIS_PKT`.
pub const SEND_RNDIS_PKT: u32 = 0x6b;
/// `SEND_RNDIS_PKT_COMPLETE`.
pub const SEND_RNDIS_PKT_COMPLETE: u32 = 0x6c;
