//! A channel's two rings in guest pages, and packets through them.

use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

use hypervkit_mem::GuestMemory;
use hypervkit_vmbus_protocol::{Packet, Ring, WriteOutcome};

use crate::PageAllocator;

/// One packet a device driver wants written to its send ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    /// Raw descriptor type.
    pub packet_type: u16,
    /// Flags (bit 0: completion requested).
    pub flags: u16,
    /// Transaction id.
    pub transaction_id: u64,
    /// Where the message starts, in 8-byte units from the start of the descriptor (2 for a plain inband packet).
    pub data_offset: u16,
    /// What follows the 16-byte descriptor.
    pub payload: Vec<u8>,
}

/// Where a ring header keeps the bytes its writer is waiting for.
const PENDING_SEND_SIZE: u64 = 0xc;

/// Where a ring header keeps its feature bits.
const FEATURE_BITS: u64 = 0x40;

/// Feature bit 0: the end that owns it uses the pending send size. The guest owns the one of its send ring: it
/// signals a host waiting for room, and a zero size means it waits for none itself (`docs/sources.md` S13).
const FEATURE_PENDING_SEND_SIZE: u32 = 1;

/// What [`ChannelRings::receive`] took.
#[derive(Debug)]
pub struct Received {
    /// The packets, oldest first.
    pub packets: Vec<Packet>,
    /// The host was waiting for this room in the receive ring: signal the channel.
    pub signal_host: bool,
}

/// The pages of one channel: the guest's send ring followed by its receive ring, each a header page and data pages.
/// Give [`ChannelRings::pages`] to [`crate::Connection::create_gpadl`] and [`ChannelRings::downstream_offset`] to
/// [`crate::Connection::open`]. The send ring's header announces the pending send size feature (bit 0 at +0x40), and
/// [`ChannelRings::receive`] says when a waiting host is to be signalled. The guest leaves its own pending send size
/// at 0, so no signal tells it that a full send ring has room: a driver that got [`WriteOutcome::Full`] tries again by
/// itself. The interrupt mask is not kept.
#[derive(Clone, Debug)]
pub struct ChannelRings {
    pages: Vec<u64>,
    downstream_offset: u32,
    send: Ring,
    receive: Ring,
}

impl ChannelRings {
    /// Takes `send_data + receive_data + 2` pages, zeroes the two header pages and sets the send ring's feature bit.
    /// `None` with no data page on a side, too few pages, or pages `memory` does not back; nothing stays allocated
    /// then.
    pub fn allocate(
        pages: &mut PageAllocator,
        memory: &mut impl GuestMemory,
        send_data: usize,
        receive_data: usize,
    ) -> Option<Self> {
        if send_data == 0 || receive_data == 0 {
            return None;
        }
        let offset = send_data.checked_add(1)?;
        let total = offset.checked_add(receive_data)?.checked_add(1)?;
        let downstream_offset = u32::try_from(offset).ok()?;
        let frames = pages.alloc(total)?;
        let zero = [0u8; 4096];
        let zeroed = [frames[0], frames[offset]]
            .into_iter()
            .all(|pfn| memory.write(pfn * 4096, &zero))
            && memory.write(
                frames[0] * 4096 + FEATURE_BITS,
                &FEATURE_PENDING_SEND_SIZE.to_le_bytes(),
            );
        let rings = zeroed
            .then(|| Ring::new(frames[..offset].to_vec()).zip(Ring::new(frames[offset..].to_vec())))
            .flatten();
        let Some((send, receive)) = rings else {
            pages.free(&frames);
            return None;
        };
        Some(Self {
            pages: frames,
            downstream_offset,
            send,
            receive,
        })
    }

    /// The page frame numbers, send ring first.
    #[must_use]
    pub fn pages(&self) -> &[u64] {
        &self.pages
    }

    /// Where the receive ring starts, in pages: what OPEN carries.
    #[must_use]
    pub fn downstream_offset(&self) -> u32 {
        self.downstream_offset
    }

    /// Writes one packet to the send ring. The caller then signals the channel (`HvSignalEvent` with the offer's
    /// connection id).
    pub fn send(
        &self,
        memory: &mut impl GuestMemory,
        packet_type: u16,
        transaction_id: u64,
        flags: u16,
        payload: &[u8],
    ) -> WriteOutcome {
        self.send
            .try_write_packet_at(memory, packet_type, transaction_id, flags, 2, payload)
    }

    /// [`ChannelRings::send`] for a driver's [`Outgoing`].
    pub fn post(&self, memory: &mut impl GuestMemory, packet: &Outgoing) -> WriteOutcome {
        self.send.try_write_packet_at(
            memory,
            packet.packet_type,
            packet.transaction_id,
            packet.flags,
            packet.data_offset,
            &packet.payload,
        )
    }

    /// Takes up to `max` packets from the receive ring. When [`Received::signal_host`] is set the caller signals the
    /// channel, as after a send.
    pub fn receive(&self, memory: &mut impl GuestMemory, max: usize) -> Received {
        let size = self.receive.data_size();
        let start = self.receive.indices(memory).map_or(0, |(_, read)| read);
        let mut at = start;
        let packets = self
            .receive
            .read_limited(memory, max, size)
            .into_iter()
            .filter_map(|bytes| {
                let offset = at;
                // Each packet is followed by the 8-byte trailer.
                at = (at + bytes.len() + 8) % size;
                Packet::from_bytes(offset, bytes)
            })
            .collect();
        Received {
            packets,
            signal_host: self.made_room_for_host(memory, start),
        }
    }

    /// Whether moving the receive ring's read index on from `start` took the free space past the pending send size the
    /// host left in the header (`docs/vmbus-observed.md`, "Rings and packets"). 0 means the host waits for nothing.
    fn made_room_for_host(&self, memory: &impl GuestMemory, start: usize) -> bool {
        let size = self.receive.data_size();
        // The read index is published before the pending size is read, so a host that sets the size after this look
        // sees the new index when it checks for room again.
        fence(Ordering::SeqCst);
        let header = self.receive.pages()[0].wrapping_mul(4096);
        let mut pending = [0; 4];
        if !memory.read(header.wrapping_add(PENDING_SEND_SIZE), &mut pending) {
            return false;
        }
        let pending = u32::from_le_bytes(pending) as usize;
        let Some((write, read)) = self.receive.indices(memory) else {
            return false;
        };
        if pending == 0 || start >= size || write >= size || read >= size {
            return false;
        }
        let free = size - (write + size - read) % size;
        let taken = (read + size - start) % size;
        free > pending && free.saturating_sub(taken) <= pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypervkit_vmbus_protocol::SparseMemory;

    /// The rings, their memory and the host's view of the guest's receive ring, holding two 1528-byte packets of its
    /// 4096 bytes and waiting for `pending`.
    fn blocked(pending: u32) -> (ChannelRings, SparseMemory) {
        let mut memory = SparseMemory::new();
        (16..20).for_each(|pfn| memory.map_page(pfn));
        let mut pages = PageAllocator::new(16, 4).unwrap();
        let rings = ChannelRings::allocate(&mut pages, &mut memory, 1, 1).unwrap();
        let host = Ring::new(rings.pages()[2..].to_vec()).unwrap();
        assert!(host.write(&mut memory, &[1; 1500]));
        assert!(host.write(&mut memory, &[2; 1500]));
        let at = rings.pages()[2] * 4096 + PENDING_SEND_SIZE;
        assert!(GuestMemory::write(&mut memory, at, &pending.to_le_bytes()));
        (rings, memory)
    }

    /// The signal of each of two one-packet reads.
    fn signals(pending: u32) -> [bool; 2] {
        let (rings, mut memory) = blocked(pending);
        [(); 2].map(|()| {
            let got = rings.receive(&mut memory, 1);
            assert_eq!(got.packets.len(), 1);
            got.signal_host
        })
    }

    #[test]
    fn the_send_ring_announces_the_pending_send_size_feature() {
        let (rings, memory) = blocked(0);
        let header = |pfn: u64| memory.read(pfn * 4096, 0x44).unwrap();
        let send = header(rings.pages()[0]);
        assert_eq!(send[0x40..], 1u32.to_le_bytes());
        assert_eq!(send[..0x40], [0; 0x40], "nothing else is set");
        // The receive ring's bit is the host's to set.
        assert_eq!(header(rings.pages()[2])[0x40..], [0; 4]);
    }

    #[test]
    fn a_waiting_host_is_signalled_once_when_the_room_it_wants_appears() {
        assert_eq!(signals(0), [false, false], "nobody waits");
        assert_eq!(signals(1528), [true, false]);
        assert_eq!(signals(3000), [false, true]);
        assert_eq!(signals(100), [false, false], "it already had the room");
        assert_eq!(signals(4096), [false, false], "never enough");
    }
}
