//! SynIC page layouts: the message page (SIMP) and the event flags page (SIEFP), and the slot-delivery rule.

/// The number of SINTs, hence of slots on the message page and arrays on the event flags page (TLFS 6.0b 11.9, p.118).
pub const SINT_COUNT: usize = 16;
/// Bytes in one message slot (TLFS 6.0b 11.9, p.118; 11.10, pp.120-121; observed in binary, not catalogue-backed:
/// `winhvr.sys` addresses slot `sint * 0x100`).
pub const MESSAGE_SLOT_SIZE: usize = 256;
/// Bytes in the message header (TLFS 6.0b 11.10, pp.120-121).
pub const MESSAGE_HEADER_SIZE: usize = 16;
/// Largest message payload, 240 bytes (TLFS 6.0b 11.10, pp.120-121; 11.11, p.129).
pub const MESSAGE_PAYLOAD_MAX: usize = 240;
/// Bytes of the message page: 16 slots of 256 bytes (TLFS 6.0b 11.9, p.118).
pub const MESSAGE_PAGE_SIZE: usize = SINT_COUNT * MESSAGE_SLOT_SIZE;
/// `HvMessageTypeNone`, zero: a slot holding it is empty (TLFS 6.0b 11.9, p.118).
pub const MESSAGE_TYPE_NONE: u32 = 0;
/// Message-type values with the high bit set are hypervisor-reserved; guest types are 1 to 0x7FFF_FFFF (TLFS 6.0b
/// 11.10-11.11, pp.120-129).
pub const MESSAGE_TYPE_RESERVED_BIT: u32 = 0x8000_0000;
/// `HvMessageTimerExpired`, 0x8000_0010, posted by a synthetic timer (TLFS 6.0b 12.1-12.5, pp.133-138).
pub const MESSAGE_TYPE_TIMER_EXPIRED: u32 = 0x8000_0010;
/// Header flags bit 0: `MessagePending` (TLFS 6.0b 11.10, pp.120-121).
pub const MESSAGE_FLAG_PENDING: u8 = 1;
/// Event flags per SINT: `HV_EVENT_FLAGS_COUNT` = 2048 (TLFS 6.0b 11.10, p.121).
pub const EVENT_FLAGS_PER_SINT: usize = 2048;
/// Bytes of one event flag array: 2048 bits, which is 256 bytes (TLFS 6.0b 11.9, p.118).
pub const EVENT_FLAGS_BYTES_PER_SINT: usize = EVENT_FLAGS_PER_SINT / 8;
/// Bytes of the event flags page: 16 arrays (TLFS 6.0b 11.9, p.118).
pub const EVENT_FLAGS_PAGE_SIZE: usize = SINT_COUNT * EVENT_FLAGS_BYTES_PER_SINT;

// Header layout, in the order TLFS 6.0b 11.10 lists it: type 32 bits, reserved 16, flags 8, payload size 8, then a
// 64-bit origination ID. The offsets below follow from that order.
const OFF_TYPE: usize = 0;
const OFF_FLAGS: usize = 6;
const OFF_PAYLOAD_SIZE: usize = 7;
const OFF_ORIGIN: usize = 8;

/// A buffer had the wrong length for a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongLength {
    /// The length found.
    pub found: usize,
    /// The length required.
    pub expected: usize,
}

/// Why a message could not be delivered into a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliverError {
    /// The SINT number is 16 or more.
    NoSuchSint,
    /// The payload is over 240 bytes (TLFS 6.0b 11.11, p.129).
    PayloadTooLarge,
    /// The message type is zero (`HvMessageTypeNone`), which would leave the slot looking empty (TLFS 6.0b 11.11,
    /// p.129 rejects a zero type in `HvPostMessage`).
    TypeNone,
}

/// The outcome of offering a message to a slot (TLFS 6.0b 11.4, pp.110-111).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The slot was empty: the message was copied in and the SINT's edge interrupt should be raised (it is lost when
    /// the SINT is masked or the APIC is software-disabled, which this type does not model).
    Delivered,
    /// The slot held a message: nothing was written and no interrupt is due; the message stays queued by the caller and
    /// is retried after an EOI, an EOM write or another enqueue.
    SlotOccupied,
}

/// The message page (SIMP page): 16 slots of 256 bytes over a caller-owned 4096-byte buffer.
#[derive(Debug)]
pub struct MessagePage<'a> {
    bytes: &'a mut [u8],
}

impl<'a> MessagePage<'a> {
    /// Wraps a buffer of exactly [`MESSAGE_PAGE_SIZE`] bytes.
    ///
    /// # Errors
    /// [`WrongLength`] when the buffer has another length.
    pub fn new(bytes: &'a mut [u8]) -> Result<Self, WrongLength> {
        if bytes.len() == MESSAGE_PAGE_SIZE {
            Ok(Self { bytes })
        } else {
            Err(WrongLength {
                found: bytes.len(),
                expected: MESSAGE_PAGE_SIZE,
            })
        }
    }

    fn slot(&self, sint: usize) -> Option<&[u8]> {
        let start = sint.checked_mul(MESSAGE_SLOT_SIZE)?;
        self.bytes.get(start..start.checked_add(MESSAGE_SLOT_SIZE)?)
    }

    fn slot_mut(&mut self, sint: usize) -> Option<&mut [u8]> {
        let start = sint.checked_mul(MESSAGE_SLOT_SIZE)?;
        self.bytes
            .get_mut(start..start.checked_add(MESSAGE_SLOT_SIZE)?)
    }

    /// The message type in a slot, or `None` for a SINT number of 16 or more.
    #[must_use]
    pub fn message_type(&self, sint: usize) -> Option<u32> {
        let s = self.slot(sint)?;
        Some(u32::from_le_bytes([
            s[OFF_TYPE],
            s[OFF_TYPE + 1],
            s[OFF_TYPE + 2],
            s[OFF_TYPE + 3],
        ]))
    }

    /// Whether the slot is empty (its type is zero); `false` for a SINT number of 16 or more.
    #[must_use]
    pub fn is_empty(&self, sint: usize) -> bool {
        self.message_type(sint) == Some(MESSAGE_TYPE_NONE)
    }

    /// The header flags byte of a slot.
    #[must_use]
    pub fn flags(&self, sint: usize) -> Option<u8> {
        self.slot(sint).map(|s| s[OFF_FLAGS])
    }

    /// Whether `MessagePending` is set in a slot's header.
    #[must_use]
    pub fn message_pending(&self, sint: usize) -> Option<bool> {
        self.flags(sint).map(|f| f & MESSAGE_FLAG_PENDING != 0)
    }

    /// Sets or clears `MessagePending` in a slot's header; `false` for a SINT number of 16 or more.
    pub fn set_message_pending(&mut self, sint: usize, pending: bool) -> bool {
        let Some(s) = self.slot_mut(sint) else {
            return false;
        };
        if pending {
            s[OFF_FLAGS] |= MESSAGE_FLAG_PENDING;
        } else {
            s[OFF_FLAGS] &= !MESSAGE_FLAG_PENDING;
        }
        true
    }

    /// The payload size byte of a slot's header.
    #[must_use]
    pub fn payload_size(&self, sint: usize) -> Option<u8> {
        self.slot(sint).map(|s| s[OFF_PAYLOAD_SIZE])
    }

    /// The origination ID of a slot's header: the sender partition or the port ID (TLFS 6.0b 11.10, pp.120-121).
    #[must_use]
    pub fn origination_id(&self, sint: usize) -> Option<u64> {
        let s = self.slot(sint)?;
        let mut b = [0u8; 8];
        b.copy_from_slice(&s[OFF_ORIGIN..OFF_ORIGIN + 8]);
        Some(u64::from_le_bytes(b))
    }

    /// The 240-byte payload area of a slot (only the first [`Self::payload_size`] bytes are meaningful).
    #[must_use]
    pub fn payload(&self, sint: usize) -> Option<&[u8]> {
        self.slot(sint).map(|s| &s[MESSAGE_HEADER_SIZE..])
    }

    /// Offers a message to a slot: copies it in only if the slot is empty, otherwise reports it occupied and writes
    /// nothing (TLFS 6.0b 11.4, pp.110-111). The reserved header field and the payload bytes past `payload.len()` are
    /// zeroed. `MessagePending` is left clear.
    ///
    /// # Errors
    /// [`DeliverError`] for a SINT of 16 or more, a payload over 240 bytes or a zero message type.
    pub fn deliver(
        &mut self,
        sint: usize,
        message_type: u32,
        origination_id: u64,
        payload: &[u8],
    ) -> Result<Delivery, DeliverError> {
        if payload.len() > MESSAGE_PAYLOAD_MAX {
            return Err(DeliverError::PayloadTooLarge);
        }
        if message_type == MESSAGE_TYPE_NONE {
            return Err(DeliverError::TypeNone);
        }
        if sint >= SINT_COUNT {
            return Err(DeliverError::NoSuchSint);
        }
        if !self.is_empty(sint) {
            return Ok(Delivery::SlotOccupied);
        }
        let len = u8::try_from(payload.len()).map_err(|_| DeliverError::PayloadTooLarge)?;
        let s = self.slot_mut(sint).ok_or(DeliverError::NoSuchSint)?;
        s.fill(0);
        s[OFF_PAYLOAD_SIZE] = len;
        s[OFF_ORIGIN..OFF_ORIGIN + 8].copy_from_slice(&origination_id.to_le_bytes());
        s[MESSAGE_HEADER_SIZE..MESSAGE_HEADER_SIZE + payload.len()].copy_from_slice(payload);
        // The type goes in last, so a reader that tests for an empty slot never sees a half-written message.
        s[OFF_TYPE..OFF_TYPE + 4].copy_from_slice(&message_type.to_le_bytes());
        Ok(Delivery::Delivered)
    }

    /// What the guest does once it has copied a message out: sets the slot's type to `HvMessageTypeNone` (TLFS 6.0b
    /// 11.4 and 11.10). Returns whether `MessagePending` was set, which tells the guest to write EOM. `None` for a SINT
    /// of 16 or more.
    pub fn consume(&mut self, sint: usize) -> Option<bool> {
        let pending = self.message_pending(sint)?;
        let s = self.slot_mut(sint)?;
        s[OFF_TYPE..OFF_TYPE + 4].copy_from_slice(&MESSAGE_TYPE_NONE.to_le_bytes());
        Some(pending)
    }
}

/// The event flags page (SIEFP page): 16 arrays of 2048 bits over a caller-owned 4096-byte buffer.
///
/// Only the per-SINT array is exposed. The bit order inside a byte is not recorded in the notes, so no accessor maps a
/// flag number to a bit yet.
// TODO(src): TLFS 6.0b 11.5 and 11.11 say HvSignalEvent sets "one bit" at the port's base flag number plus the flag
// number; which bit of which byte (or word) is not recorded in the notes, so set/test accessors are left out.
#[derive(Debug)]
pub struct EventFlagsPage<'a> {
    bytes: &'a mut [u8],
}

impl<'a> EventFlagsPage<'a> {
    /// Wraps a buffer of exactly [`EVENT_FLAGS_PAGE_SIZE`] bytes.
    ///
    /// # Errors
    /// [`WrongLength`] when the buffer has another length.
    pub fn new(bytes: &'a mut [u8]) -> Result<Self, WrongLength> {
        if bytes.len() == EVENT_FLAGS_PAGE_SIZE {
            Ok(Self { bytes })
        } else {
            Err(WrongLength {
                found: bytes.len(),
                expected: EVENT_FLAGS_PAGE_SIZE,
            })
        }
    }

    /// The 256-byte array of one SINT, or `None` for a SINT number of 16 or more.
    #[must_use]
    pub fn flags(&self, sint: usize) -> Option<&[u8]> {
        let start = sint.checked_mul(EVENT_FLAGS_BYTES_PER_SINT)?;
        self.bytes
            .get(start..start.checked_add(EVENT_FLAGS_BYTES_PER_SINT)?)
    }

    /// The 256-byte array of one SINT, mutable.
    pub fn flags_mut(&mut self, sint: usize) -> Option<&mut [u8]> {
        let start = sint.checked_mul(EVENT_FLAGS_BYTES_PER_SINT)?;
        self.bytes
            .get_mut(start..start.checked_add(EVENT_FLAGS_BYTES_PER_SINT)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_notes() {
        assert_eq!(SINT_COUNT, 16);
        assert_eq!(MESSAGE_SLOT_SIZE, 256);
        assert_eq!(MESSAGE_HEADER_SIZE + MESSAGE_PAYLOAD_MAX, MESSAGE_SLOT_SIZE);
        assert_eq!(MESSAGE_PAYLOAD_MAX, 240);
        assert_eq!(EVENT_FLAGS_PER_SINT, 2048);
        assert_eq!(EVENT_FLAGS_BYTES_PER_SINT, 256);
        assert_eq!(MESSAGE_PAGE_SIZE, 4096);
        assert_eq!(EVENT_FLAGS_PAGE_SIZE, 4096);
        assert_eq!(MESSAGE_TYPE_TIMER_EXPIRED, 0x8000_0010);
    }

    #[test]
    fn pages_refuse_a_wrong_length() {
        let mut short = [0u8; 100];
        assert_eq!(
            MessagePage::new(&mut short).unwrap_err(),
            WrongLength {
                found: 100,
                expected: 4096
            }
        );
        assert!(EventFlagsPage::new(&mut short).is_err());
    }

    #[test]
    fn delivery_only_into_an_empty_slot() {
        let mut buf = vec![0u8; MESSAGE_PAGE_SIZE];
        let mut page = MessagePage::new(&mut buf).unwrap();
        assert!(page.is_empty(2));
        assert_eq!(page.deliver(2, 7, 0x1122, b"abc"), Ok(Delivery::Delivered));
        assert!(!page.is_empty(2));
        assert_eq!(page.message_type(2), Some(7));
        assert_eq!(page.payload_size(2), Some(3));
        assert_eq!(page.origination_id(2), Some(0x1122));
        assert_eq!(&page.payload(2).unwrap()[..3], b"abc");
        // A second message finds the slot occupied and changes nothing.
        assert_eq!(
            page.deliver(2, 9, 0x99, b"zzzz"),
            Ok(Delivery::SlotOccupied)
        );
        assert_eq!(page.message_type(2), Some(7));
        assert_eq!(page.payload_size(2), Some(3));
        // Other slots are independent.
        assert!(page.is_empty(3));
        assert_eq!(page.deliver(3, 9, 1, &[]), Ok(Delivery::Delivered));
        // After the guest consumes it, the slot takes a message again.
        assert_eq!(page.consume(2), Some(false));
        assert!(page.is_empty(2));
        assert_eq!(page.deliver(2, 9, 0x99, b"zzzz"), Ok(Delivery::Delivered));
        assert_eq!(page.payload_size(2), Some(4));
    }

    #[test]
    fn header_bytes_follow_the_recorded_order() {
        let mut buf = vec![0u8; MESSAGE_PAGE_SIZE];
        {
            let mut page = MessagePage::new(&mut buf).unwrap();
            page.deliver(1, 0x0102_0304, 0x0807_0605_0403_0201, &[0xEE])
                .unwrap();
            assert!(page.set_message_pending(1, true));
        }
        let slot = &buf[256..512];
        assert_eq!(&slot[0..4], &[4, 3, 2, 1]);
        assert_eq!(slot[6], 1);
        assert_eq!(slot[7], 1);
        assert_eq!(&slot[8..16], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(slot[16], 0xEE);
    }

    #[test]
    fn pending_flag_is_reported_on_consume() {
        let mut buf = vec![0u8; MESSAGE_PAGE_SIZE];
        let mut page = MessagePage::new(&mut buf).unwrap();
        page.deliver(0, 5, 0, &[]).unwrap();
        page.set_message_pending(0, true);
        assert_eq!(page.consume(0), Some(true));
        assert_eq!(page.consume(16), None);
    }

    #[test]
    fn delivery_errors() {
        let mut buf = vec![0u8; MESSAGE_PAGE_SIZE];
        let mut page = MessagePage::new(&mut buf).unwrap();
        assert_eq!(page.deliver(16, 1, 0, &[]), Err(DeliverError::NoSuchSint));
        assert_eq!(page.deliver(0, 0, 0, &[]), Err(DeliverError::TypeNone));
        assert_eq!(
            page.deliver(0, 1, 0, &[0u8; 241]),
            Err(DeliverError::PayloadTooLarge)
        );
        assert_eq!(page.deliver(0, 1, 0, &[0u8; 240]), Ok(Delivery::Delivered));
        assert!(!page.is_empty(0));
    }

    #[test]
    fn event_flag_arrays_are_256_bytes_each() {
        let mut buf = vec![0u8; EVENT_FLAGS_PAGE_SIZE];
        {
            let mut page = EventFlagsPage::new(&mut buf).unwrap();
            page.flags_mut(15).unwrap()[255] = 0xFF;
            assert_eq!(page.flags(15).unwrap().len(), 256);
            assert!(page.flags(16).is_none());
        }
        assert_eq!(buf[4095], 0xFF);
    }
}
