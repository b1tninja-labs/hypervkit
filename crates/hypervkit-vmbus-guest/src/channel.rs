//! A channel's two rings in guest pages, and packets through them.

use alloc::vec::Vec;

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

/// The pages of one channel: the guest's send ring followed by its receive ring, each a header page and data pages.
/// Give [`ChannelRings::pages`] to [`crate::Connection::create_gpadl`] and [`ChannelRings::downstream_offset`] to
/// [`crate::Connection::open`]. The ring's interrupt mask and pending send size are not kept.
#[derive(Clone, Debug)]
pub struct ChannelRings {
    pages: Vec<u64>,
    downstream_offset: u32,
    send: Ring,
    receive: Ring,
}

impl ChannelRings {
    /// Takes `send_data + receive_data + 2` pages and zeroes the two header pages. `None` with no data page on a
    /// side, too few pages, or pages `memory` does not back; nothing stays allocated then.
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
            .all(|pfn| memory.write(pfn * 4096, &zero));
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

    /// Takes up to `max` packets from the receive ring.
    pub fn receive(&self, memory: &mut impl GuestMemory, max: usize) -> Vec<Packet> {
        let size = self.receive.data_size();
        let mut at = self.receive.indices(memory).map_or(0, |(_, read)| read);
        self.receive
            .read_limited(memory, max, size)
            .into_iter()
            .filter_map(|bytes| {
                let offset = at;
                // Each packet is followed by the 8-byte trailer.
                at = (at + bytes.len() + 8) % size;
                Packet::from_bytes(offset, bytes)
            })
            .collect()
    }
}
