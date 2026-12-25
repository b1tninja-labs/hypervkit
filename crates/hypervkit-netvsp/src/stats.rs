#[cfg(doc)]
use super::{
    MAX_INJECT_FRAME, MAX_INJECT_QUEUE, NVSP_STATUS_FAIL, NetVspResponder, RECV_RING_PAGES,
};
#[cfg(doc)]
use hypervkit_netvsc_protocol::{MAX_FRAME, MIN_FRAME};

/// Counters of one responder. All saturate; none is reset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetVspStats {
    /// Packets handed to the responder.
    pub packets: u64,
    /// `INIT` answered with status 1.
    pub init_accepted: u64,
    /// `INIT` answered with status 0 (version range excluded 6.1).
    pub init_refused: u64,
    /// `NDIS_CONFIG` accepted silently.
    pub ndis_config: u64,
    /// `NDIS_VER` accepted silently.
    pub ndis_ver: u64,
    /// `RECV_BUF` answered with status 1.
    pub recv_buf: u64,
    /// `RECV_BUF` refused (GPADL unknown or under [`RECV_RING_PAGES`] pages) with [`NVSP_STATUS_FAIL`].
    pub recv_buf_refused: u64,
    /// `SEND_BUF` answered.
    pub send_buf: u64,
    /// `REVOKE_RECV_BUF` accepted silently (the receive buffer and every section in flight were forgotten).
    pub revoke_recv_buf: u64,
    /// `REVOKE_SEND_BUF` accepted silently.
    pub revoke_send_buf: u64,
    /// Type-9 (GPA direct) packets that produced no reply (see the reason counters below).
    pub rndis_dropped: u64,
    /// Type-9 packets whose error (a reason counter below) was still completed with `{0x6c, 1}`.
    pub rndis_error_completed: u64,
    /// Type-9 packets answered on the control channel (an RNDIS response and a completion, or a completion alone).
    pub rndis_answered: u64,
    /// Type-9 packets of NVSP channel type other than 1 (data), completed only. Not in `rndis_answered`.
    pub rndis_data_completed: u64,
    /// Packets that needed only a `{0x6c, 1}` completion whose guest packet did not ask for one (flags bit 0 clear),
    /// so nothing was sent.
    pub completions_not_requested: u64,
    /// Guest completions of a type-7 packet of this responder (a receive-buffer section was released).
    pub completions_matched: u64,
    /// Guest completions of a transaction id this responder has no section in flight for.
    pub completions_unmatched: u64,
    /// Type-9 control packets with an answer, refused because every section of the ring was still with the guest.
    pub rndis_no_section: u64,
    /// RNDIS `INITIALIZE` answered.
    pub rndis_init: u64,
    /// RNDIS `QUERY` answered.
    pub rndis_query: u64,
    /// RNDIS `SET` answered.
    pub rndis_set: u64,
    /// RNDIS `KEEPALIVE` answered (only under `NetProfile::WindowsShaped`; otherwise it is only completed).
    pub rndis_keepalive: u64,
    /// RNDIS messages (HALT, keepalive, unknown) and data-channel packets only completed.
    pub rndis_completed_only: u64,
    /// Inband (type 6, send-buffer section) `SEND_RNDIS_PKT` packets completed without being read.
    pub data_completed: u64,
    /// Type-9 packets rejected for layout (ranges, offsets, NVSP type, RNDIS length).
    pub rndis_bad_layout: u64,
    /// Type-9 packets whose request or response pages could not be read or written, or that had no receive buffer.
    pub rndis_memory_errors: u64,
    /// The OID of the most recent `QUERY`, 0 if none.
    pub last_query_oid: u32,
    /// The OID of the most recent `SET`, 0 if none.
    pub last_set_oid: u32,
    /// Guest completions (type 0xb), counted.
    pub guest_completions: u64,
    /// Packets dropped because the descriptor type was neither 6, 9 nor 0xb.
    pub dropped_kind: u64,
    /// Inband packets too short for their message.
    pub dropped_length: u64,
    /// Inband packets with an NVSP type not listed above.
    pub dropped_other_type: u64,
    /// Synchronous requests (`INIT`, `RECV_BUF`, `SEND_BUF`) that got no reply and changed no state because they
    /// lacked the completion-requested flag or carried transaction id 0 (`NetProfile::WindowsShaped` only). Counted in
    /// [`NetVspStats::dropped`].
    pub dropped_no_completion: u64,
    /// Host packets refused for a payload above the maximum packet size (`NetProfile::WindowsShaped` only). They were
    /// already counted in their outcome counter, so this one is **not** part of [`NetVspStats::accounted`].
    pub refused_oversize: u64,
    /// The GPADL handle of the most recent `RECV_BUF`, 0 if none.
    pub last_recv_gpadl: u32,
    /// The GPADL handle of the most recent `SEND_BUF`, 0 if none.
    pub last_send_gpadl: u32,
    /// The `(min, max)` of the most recent `INIT`.
    pub last_init_range: (u32, u32),
    // ---- Stage 3: the frame path. These detail the outcome counters above (a data packet is still counted once in
    // `rndis_data_completed`, `data_completed` or `completions_not_requested`), so `accounted()` is unchanged. ----
    /// Ethernet frames the guest sent that were handed to the sink.
    pub data_frames: u64,
    /// Bytes of those frames.
    pub data_bytes: u64,
    /// Data messages that were completed without a frame reaching the sink (every reason below counts here too). A
    /// packet that carries several messages counts at most one, the first that gave no frame.
    pub data_malformed: u64,
    /// ... the RNDIS message was not a `PACKET_MSG`.
    pub data_not_packet_msg: u64,
    /// ... the RNDIS lengths or offsets did not fit the message.
    pub data_bad_layout: u64,
    /// ... the frame was under [`MIN_FRAME`] bytes.
    pub data_frame_too_short: u64,
    /// ... the frame was over [`MAX_FRAME`] bytes.
    pub data_frame_too_long: u64,
    /// ... the send-buffer section index or size was out of range, or the message was not in channel type 0.
    pub data_bad_section: u64,
    /// ... there was no send buffer, or no memory access, or the guest's pages could not be read.
    pub data_unreadable: u64,
    /// Guest completions of a data frame (a type-7 packet from [`NetVspResponder::inject_frame`]) with status 1.
    pub inject_completed_ok: u64,
    /// Guest completions of such a packet with any other status, and the most recent status of either kind.
    pub inject_completed_other: u64,
    /// The status word of the guest's most recent completion of an injected frame, `None` before one.
    pub last_inject_status: Option<u32>,
    /// Frames put in the receive buffer and published to the guest.
    pub inject_published: u64,
    /// Polls that found a queued frame and every section of the ring with the guest (the frame stays queued).
    pub inject_no_section: u64,
    /// Polls that found a queued frame and no receive buffer (the frame stays queued).
    pub inject_no_buffer: u64,
    /// Queued frames dropped because the write into the receive buffer failed.
    pub inject_write_errors: u64,
    /// Frames accepted into the queue.
    pub inject_queued: u64,
    /// Frames refused because the queue held [`MAX_INJECT_QUEUE`] already.
    pub inject_refused_full: u64,
    /// Frames refused for being under [`MIN_FRAME`] or over [`MAX_INJECT_FRAME`] bytes.
    pub inject_refused_size: u64,
    /// Queued frames dropped because the message with its trailing pad (`NetVspResponder::with_trailing_pad`) did not
    /// fit a receive section although the unpadded one would have.
    pub inject_pad_dropped: u64,
    // ---- Media indications (`NetProfile::WindowsShaped` only). Not guest packets: not part of `accounted()`. ----
    /// `NetVspLink::set_link` calls.
    pub media_requested: u64,
    /// Requests replaced by a request for the other state before they were published.
    pub media_superseded: u64,
    /// `INDICATE_STATUS` messages put in the receive buffer and published to the guest.
    pub media_published: u64,
    /// Requests discarded because the responder is not `NetProfile::WindowsShaped`.
    pub media_refused_profile: u64,
    /// Polls that found a pending request and no receive buffer (the request stays pending).
    pub media_no_buffer: u64,
    /// Polls that found a pending request and every section of the ring with the guest (the request stays pending).
    pub media_no_section: u64,
    /// Requests dropped because the write into the receive buffer failed.
    pub media_write_errors: u64,
    // ---- Hybrid sends (`NetProfile::WindowsShaped` only); these detail `data_malformed` and the data outcomes. ----
    /// Type-9 data packets assembled from a send-buffer section and trailing ranges.
    pub data_hybrid: u64,
    /// Type-9 data packets whose NVSP section index and size contradict each other (index `0xffffffff` with a size,
    /// a real index with size 0, or no room for the two words); counted in `data_malformed` too.
    pub data_hybrid_bad_shape: u64,
}

impl NetVspStats {
    /// Replies the responder produced.
    #[must_use]
    pub fn replies(&self) -> u64 {
        self.init_accepted
            .saturating_add(self.init_refused)
            .saturating_add(self.recv_buf)
            .saturating_add(self.recv_buf_refused)
            .saturating_add(self.send_buf)
            .saturating_add(self.rndis_answered)
            .saturating_add(self.rndis_error_completed)
            .saturating_add(self.rndis_data_completed)
            .saturating_add(self.data_completed)
    }

    /// Packets that were neither answered nor counted as accepted-silently or guest completions.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.rndis_dropped
            .saturating_add(self.dropped_kind)
            .saturating_add(self.dropped_length)
            .saturating_add(self.dropped_other_type)
            .saturating_add(self.dropped_no_completion)
    }

    /// Every packet is exactly one of: replied, silently accepted, a guest completion, or dropped.
    #[must_use]
    pub fn accounted(&self) -> u64 {
        self.replies()
            .saturating_add(self.ndis_config)
            .saturating_add(self.ndis_ver)
            .saturating_add(self.revoke_recv_buf)
            .saturating_add(self.revoke_send_buf)
            .saturating_add(self.completions_not_requested)
            .saturating_add(self.guest_completions)
            .saturating_add(self.dropped())
    }
}
