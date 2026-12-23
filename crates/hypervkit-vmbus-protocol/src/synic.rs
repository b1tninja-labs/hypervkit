//! The SynIC `HV_MESSAGE` slot: 256 bytes, message type u32 at +0, payload size u8 at +4, payload from +16.

use alloc::vec::Vec;

/// Size of one SynIC message slot.
pub const SLOT_SIZE: usize = 256;
/// Offset of the payload inside a slot.
pub const PAYLOAD_OFFSET: usize = 16;
/// Largest payload a slot carries.
pub const MAX_PAYLOAD: usize = SLOT_SIZE - PAYLOAD_OFFSET;
/// Message type of a VMBus channel message.
pub const MESSAGE_TYPE_CHANNEL: u32 = 1;

/// One SynIC message: a type and up to 240 bytes of payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HvMessage {
    /// The message type (1 for a VMBus channel message).
    pub message_type: u32,
    /// The payload, at most [`MAX_PAYLOAD`] bytes.
    pub payload: Vec<u8>,
}

impl HvMessage {
    /// A channel message (type 1) carrying `payload`; `None` if the payload does not fit a slot.
    #[must_use]
    pub fn channel(payload: Vec<u8>) -> Option<Self> {
        (payload.len() <= MAX_PAYLOAD).then_some(Self {
            message_type: MESSAGE_TYPE_CHANNEL,
            payload,
        })
    }

    /// The 256-byte slot image: type at +0, payload size at +4, payload at +16, the rest zero.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SLOT_SIZE] {
        let mut slot = [0u8; SLOT_SIZE];
        slot[0..4].copy_from_slice(&self.message_type.to_le_bytes());
        let len = self.payload.len().min(MAX_PAYLOAD);
        slot[4] = u8::try_from(len).unwrap_or(u8::MAX);
        slot[PAYLOAD_OFFSET..PAYLOAD_OFFSET + len].copy_from_slice(&self.payload[..len]);
        slot
    }

    /// Reads a slot image; `None` if it is shorter than a header or the size byte overruns it or exceeds [`MAX_PAYLOAD`].
    #[must_use]
    pub fn from_bytes(slot: &[u8]) -> Option<Self> {
        if slot.len() < PAYLOAD_OFFSET {
            return None;
        }
        let len = usize::from(slot[4]);
        if len > MAX_PAYLOAD {
            return None;
        }
        let payload = slot.get(PAYLOAD_OFFSET..PAYLOAD_OFFSET + len)?;
        Some(Self {
            message_type: u32::from_le_bytes(slot[0..4].try_into().ok()?),
            payload: payload.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_the_prototype() {
        // Prototype: channel_message(15, body of 16 bytes) -> size byte 8 + 16, kind at +16, body at +24.
        let m = HvMessage::channel(vec![15, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]).unwrap();
        let slot = m.to_bytes();
        assert_eq!(slot.len(), 256);
        assert_eq!(slot[0..4], 1u32.to_le_bytes());
        assert_eq!(slot[4], 12);
        assert_eq!(slot[16], 15);
        assert_eq!(slot[24..28], [1, 2, 3, 4]);
        assert!(slot[28..].iter().all(|b| *b == 0));
        assert!(slot[5..16].iter().all(|b| *b == 0));
    }

    #[test]
    fn round_trips_and_rejects_oversize_or_truncated() {
        let m = HvMessage::channel(vec![7; MAX_PAYLOAD]).unwrap();
        assert_eq!(HvMessage::from_bytes(&m.to_bytes()), Some(m));
        assert!(HvMessage::channel(vec![0; MAX_PAYLOAD + 1]).is_none());
        assert!(HvMessage::from_bytes(&[0; 8]).is_none());
        let mut slot = [0u8; 20];
        slot[4] = 9;
        assert!(HvMessage::from_bytes(&slot).is_none());
    }
}
