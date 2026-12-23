//! The VMBus packet descriptor: what both ends read in front of every packet in a ring.

use alloc::vec::Vec;

/// The packet descriptor type. Values are from `docs/vmbus-observed.md`; see the module notes for confidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketKind {
    /// 6.
    Inband,
    /// 7. Body layout unconfirmed.
    TransferPages,
    /// 9. Body layout unconfirmed.
    GpaDirect,
    /// 0xb. Body layout unconfirmed.
    Completion,
    /// Any other value, raw.
    Other(u16),
}

impl PacketKind {
    /// The kind of a raw descriptor type.
    #[must_use]
    pub fn from_raw(raw: u16) -> Self {
        match raw {
            6 => Self::Inband,
            7 => Self::TransferPages,
            9 => Self::GpaDirect,
            0xb => Self::Completion,
            other => Self::Other(other),
        }
    }

    /// The raw descriptor type.
    #[must_use]
    pub fn raw(self) -> u16 {
        match self {
            Self::Inband => 6,
            Self::TransferPages => 7,
            Self::GpaDirect => 9,
            Self::Completion => 0xb,
            Self::Other(raw) => raw,
        }
    }

    /// A name for reports.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Inband => "inband",
            Self::TransferPages => "transfer-pages",
            Self::GpaDirect => "gpa-direct",
            Self::Completion => "completion",
            Self::Other(_) => "unknown",
        }
    }
}

/// One packet the guest wrote, verbatim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Byte offset of the packet's first byte in the ring's data area.
    pub ring_offset: usize,
    /// Raw descriptor type.
    pub packet_type: u16,
    /// Data offset, in 8-byte units, as the guest wrote it.
    pub data_offset: u16,
    /// Length, in 8-byte units, as the guest wrote it (descriptor included, trailer not).
    pub length: u16,
    /// Flags (bit 0: completion requested).
    pub flags: u16,
    /// Transaction id.
    pub transaction_id: u64,
    /// The whole packet from the descriptor on, trailer excluded, padding included.
    pub bytes: Vec<u8>,
}

impl Packet {
    /// Decodes the descriptor of a packet as [`Ring::read`](crate::ring::Ring::read) returns it; `None` under 16 bytes.
    #[must_use]
    pub fn from_bytes(ring_offset: usize, bytes: Vec<u8>) -> Option<Self> {
        let h = bytes.get(..16)?;
        let u16_at = |i: usize| u16::from_le_bytes([h[i], h[i + 1]]);
        Some(Self {
            ring_offset,
            packet_type: u16_at(0),
            data_offset: u16_at(2),
            length: u16_at(4),
            flags: u16_at(6),
            transaction_id: u64::from_le_bytes(h[8..16].try_into().ok()?),
            bytes,
        })
    }

    /// The decoded type.
    #[must_use]
    pub fn kind(&self) -> PacketKind {
        PacketKind::from_raw(self.packet_type)
    }

    /// Whether bit 0 of the flags (completion requested) is set.
    #[must_use]
    pub fn completion_requested(&self) -> bool {
        self.flags & 1 != 0
    }

    /// The bytes from the guest's data offset on, padding included; empty if the offset is past the packet.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        let at = usize::from(self.data_offset) * 8;
        self.bytes.get(at..).unwrap_or(&[])
    }
}
