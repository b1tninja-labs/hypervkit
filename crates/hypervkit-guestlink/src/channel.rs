use std::io;

use hypervkit_virtio::vsock::{CloseReason, VsockError};

/// Why a channel ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseCause {
    /// The guest side ended; the reason is the backend's. [`CloseReason::Shutdown`] is the clean disconnect, every
    /// other reason is a reset or a refusal.
    Guest(CloseReason),
    /// The connection could not be opened.
    Connect(VsockError),
    /// The local side went away (reset, error or dropped without a shutdown) and the relay sent RST.
    Local,
    /// The relay was shut down.
    Shutdown,
    /// The guest did not answer the REQUEST within `connect_timeout`, or did not end its side within
    /// `shutdown_timeout` once the local side was finished or the relay had asked for a clean disconnect
    /// (`RelayConfig`); the relay sent RST.
    Timeout,
    /// A carrier that is not virtio-vsock (the Hyper-V socket link) ended the connection; the end is described in
    /// the carrier's own terms ([`CarrierEnd`]) instead of a vsock [`CloseReason`] it never had.
    Carrier(CarrierEnd),
}

/// How a connection of a carrier other than virtio-vsock ended. A cancel by the local side and a connect timeout
/// have their own [`CloseCause`] variants ([`CloseCause::Local`], [`CloseCause::Timeout`]) and are not repeated here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierEnd {
    /// Both sides closed gracefully; buffered data from the peer is still delivered.
    Clean,
    /// The peer closed abruptly, or went away before the connection opened.
    Reset,
    /// The peer refused the connection.
    Refused,
    /// The peer broke the carrier's protocol (out of order, oversize, over budget) and the connection was reset.
    Violation,
}

impl CloseCause {
    /// True when the stream ended cleanly: buffered data from the guest is still delivered before end of stream.
    #[must_use]
    pub fn is_clean(self) -> bool {
        matches!(
            self,
            Self::Guest(CloseReason::Shutdown) | Self::Carrier(CarrierEnd::Clean)
        )
    }
}

/// Where a channel is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelState {
    /// The REQUEST is out, no RESPONSE yet. Writes are buffered.
    Connecting,
    /// Data flows.
    Established,
    /// Over. Bytes the guest sent before a clean end can still be read.
    Closed(CloseCause),
}

/// One guest connection as an in-process byte stream. Nothing here blocks.
pub trait GuestChannel: Send {
    /// Bytes from the guest, at most `max`. `Ok(Some(empty))` when none are ready, `Ok(None)` at end of stream
    /// (clean end, everything read), `Err` after a reset or refusal.
    ///
    /// # Errors
    /// `ConnectionReset` or `ConnectionRefused` when the connection ended other than cleanly.
    fn read(&mut self, max: usize) -> io::Result<Option<Vec<u8>>>;

    /// Bytes to the guest. Returns how many were taken: 0 means the bounded buffer is full for now, not an error.
    ///
    /// # Errors
    /// `BrokenPipe` once the connection is closed, shut down or the guest said it receives no more.
    fn write(&mut self, data: &[u8]) -> io::Result<usize>;

    /// Half close of the sending side (SHUTDOWN with only the send flag, `virtio:virtio-1.4§5.10.6.5`): queued
    /// bytes drain first, then the guest is told no more will come. The receive side stays open: [`Self::read`]
    /// keeps returning the guest's bytes until it ends its side, after which the relay completes the clean
    /// disconnect (SHUTDOWN with both flags, the guest's RST). `write` after this fails.
    ///
    /// # Errors
    /// Never today; the signature allows a future carrier to fail.
    fn shutdown(&mut self) -> io::Result<()>;

    /// The channel's state.
    fn state(&self) -> ChannelState;
}

/// Opens channels to a guest by port. One per VM.
pub trait GuestLink: Send + Sync {
    /// A channel to `port` on the guest.
    ///
    /// # Errors
    /// `WouldBlock` when the relay is at its connection cap, `BrokenPipe` after the relay was shut down.
    fn open(&self, port: u32) -> io::Result<Box<dyn GuestChannel>>;

    /// What the link budgets for one connection (both rings), if it knows. A relay counts this against its own
    /// memory cap and never trusts a caller's smaller declaration over it (F21). The default is `None`.
    fn bytes_per_connection(&self) -> Option<usize> {
        None
    }
}
