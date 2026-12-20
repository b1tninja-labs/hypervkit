//! The pure Hyper-V socket layer: service ids, the well-known address table and a bounded per-connection state
//! machine. No I/O, no threads, no clock; every transition is driven by an [`Event`] the caller supplies.
//!
//! What this module rests on (`docs/ghidra-hvsocket-findings.md`, read from the Windows guest's `hvsocket.sys` on
//! 2026-12-19):
//!
//! * A Hyper-V socket address is keyed on **16-byte service ids** (GUIDs), not ports (section 5, 6). [`ServiceId`] holds
//!   the 16 bytes in wire order (the first three GUID fields little-endian).
//! * The six well-known address GUIDs ([`WELL_KNOWN`]) are bytes read from the binary (high confidence); their
//!   names are recalled from the Microsoft Learn page, not read from a catalogue (medium).
//! * The port to service id **template** ([`port_to_service_id`]) was *not* found in the Windows binary (section 5). It
//!   is an optional helper, **unconfirmed for Windows guests**; a Windows listener may use any id.
//! * There is no credit, window or payload-size constant in the Windows library (section 7). Flow control is the
//!   ring's back-pressure, modelled here as a byte budget per direction ([`HvConfig`]); the per-event data cap
//!   [`HvConfig::max_data`] is the host's choice, **not an observed value**.
//! * The connect-request and connect-result message layouts belong to the `VMBus` side and are not in this module:
//!   [`Event::ConnectRequest`] and [`Event::ConnectResult`] only say that such an exchange happened `[unc]`.

use std::collections::VecDeque;
use std::fmt;

/// Length of a service id on the wire.
pub const SERVICE_ID_LEN: usize = 16;

/// A 16-byte service id or VM id, kept in wire (GUID) order: `data1`, `data2` and `data3` little-endian, then the
/// eight trailing bytes as written.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceId([u8; SERVICE_ID_LEN]);

/// Why a GUID string did not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseIdError {
    /// Not 36 characters (after removing one pair of braces).
    Length(usize),
    /// A hyphen is missing at a position that needs one, or present where a digit belongs.
    Hyphen(usize),
    /// A character that is not a hexadecimal digit.
    NotHex(usize),
}

impl fmt::Display for ParseIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(n) => write!(f, "a GUID is 36 characters, got {n}"),
            Self::Hyphen(i) => write!(f, "hyphen expected or unexpected at position {i}"),
            Self::NotHex(i) => write!(f, "not a hexadecimal digit at position {i}"),
        }
    }
}

impl std::error::Error for ParseIdError {}

impl ServiceId {
    /// The all-zero id (`HV_GUID_ZERO`, the wildcard).
    pub const ZERO: Self = Self([0; SERVICE_ID_LEN]);

    /// An id from its wire bytes.
    #[must_use]
    pub const fn from_wire(bytes: [u8; SERVICE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The wire bytes.
    #[must_use]
    pub const fn to_wire(self) -> [u8; SERVICE_ID_LEN] {
        self.0
    }

    /// An id from the four GUID fields as printed (`data1-data2-data3-data4[0..2]-data4[2..8]`).
    #[must_use]
    pub const fn from_fields(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        let a = data1.to_le_bytes();
        let b = data2.to_le_bytes();
        let c = data3.to_le_bytes();
        Self([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], data4[0], data4[1], data4[2], data4[3],
            data4[4], data4[5], data4[6], data4[7],
        ])
    }

    /// The four GUID fields as printed.
    #[must_use]
    pub fn to_fields(self) -> (u32, u16, u16, [u8; 8]) {
        let b = self.0;
        let mut d4 = [0u8; 8];
        d4.copy_from_slice(&b[8..]);
        (
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            d4,
        )
    }

    /// Parse `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, in either case, optionally inside one pair of braces.
    ///
    /// # Errors
    /// [`ParseIdError`] naming the first problem.
    pub fn parse(text: &str) -> Result<Self, ParseIdError> {
        let inner = text
            .strip_prefix('{')
            .and_then(|t| t.strip_suffix('}'))
            .unwrap_or(text);
        let chars: Vec<char> = inner.chars().collect();
        if chars.len() != 36 {
            return Err(ParseIdError::Length(chars.len()));
        }
        let mut nibbles = [0u8; 32];
        let mut n = 0;
        for (i, c) in chars.iter().enumerate() {
            let hyphen = matches!(i, 8 | 13 | 18 | 23);
            if hyphen {
                if *c != '-' {
                    return Err(ParseIdError::Hyphen(i));
                }
                continue;
            }
            if *c == '-' {
                return Err(ParseIdError::Hyphen(i));
            }
            let v = c.to_digit(16).ok_or(ParseIdError::NotHex(i))?;
            nibbles[n] = u8::try_from(v).map_err(|_| ParseIdError::NotHex(i))?;
            n += 1;
        }
        let mut printed = [0u8; 16];
        for (i, b) in printed.iter_mut().enumerate() {
            *b = (nibbles[2 * i] << 4) | nibbles[2 * i + 1];
        }
        let data1 = u32::from_be_bytes([printed[0], printed[1], printed[2], printed[3]]);
        let data2 = u16::from_be_bytes([printed[4], printed[5]]);
        let data3 = u16::from_be_bytes([printed[6], printed[7]]);
        let mut d4 = [0u8; 8];
        d4.copy_from_slice(&printed[8..]);
        Ok(Self::from_fields(data1, data2, data3, d4))
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (d1, d2, d3, d4) = self.to_fields();
        write!(
            f,
            "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
        )
    }
}

impl fmt::Debug for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServiceId({self})")
    }
}

/// `HV_GUID_ZERO`, the wildcard address.
pub const HV_GUID_ZERO: ServiceId = ServiceId::ZERO;
/// `HV_GUID_LOOPBACK` (`e0e16197-dd56-4a10-9195-5ee7a155a838`).
pub const HV_GUID_LOOPBACK: ServiceId = ServiceId::from_fields(
    0xe0e1_6197,
    0xdd56,
    0x4a10,
    [0x91, 0x95, 0x5e, 0xe7, 0xa1, 0x55, 0xa8, 0x38],
);
/// `HV_GUID_CHILDREN` (`90db8b89-0d35-4f79-8ce9-49ea0ac8b7cd`): the default peer of an offer that names none.
pub const HV_GUID_CHILDREN: ServiceId = ServiceId::from_fields(
    0x90db_8b89,
    0x0d35,
    0x4f79,
    [0x8c, 0xe9, 0x49, 0xea, 0x0a, 0xc8, 0xb7, 0xcd],
);
/// The broadcast address (all ones).
pub const HV_GUID_BROADCAST: ServiceId = ServiceId([0xff; SERVICE_ID_LEN]);
/// `HV_GUID_SILOHOST` (`36bd0c5c-7276-4223-88ba-7d03b654c568`).
pub const HV_GUID_SILOHOST: ServiceId = ServiceId::from_fields(
    0x36bd_0c5c,
    0x7276,
    0x4223,
    [0x88, 0xba, 0x7d, 0x03, 0xb6, 0x54, 0xc5, 0x68],
);
/// `HV_GUID_PARENT` (`a42e7cda-d03f-480c-9cc2-a4de20abb878`).
pub const HV_GUID_PARENT: ServiceId = ServiceId::from_fields(
    0xa42e_7cda,
    0xd03f,
    0x480c,
    [0x9c, 0xc2, 0xa4, 0xde, 0x20, 0xab, 0xb8, 0x78],
);

/// The six well-known address ids that `hvsocket.sys` refuses as a real VM address
/// (`docs/ghidra-hvsocket-findings.md` section 5; the bytes are high confidence, the names medium).
pub const WELL_KNOWN: [(&str, ServiceId); 6] = [
    ("HV_GUID_ZERO", HV_GUID_ZERO),
    ("HV_GUID_LOOPBACK", HV_GUID_LOOPBACK),
    ("HV_GUID_CHILDREN", HV_GUID_CHILDREN),
    ("HV_GUID_BROADCAST", HV_GUID_BROADCAST),
    ("HV_GUID_SILOHOST", HV_GUID_SILOHOST),
    ("HV_GUID_PARENT", HV_GUID_PARENT),
];

/// The name of a well-known id, if it is one.
#[must_use]
pub fn well_known_name(id: ServiceId) -> Option<&'static str> {
    WELL_KNOWN
        .iter()
        .find(|(_, known)| *known == id)
        .map(|(name, _)| *name)
}

/// True when `id` may be a real VM's address: not one of the [`WELL_KNOWN`] ids. The Windows provider rejects all
/// six as its own or its parent's address with `0xC000000D`.
#[must_use]
pub fn is_vm_id(id: ServiceId) -> bool {
    well_known_name(id).is_none()
}

/// A Hyper-V socket endpoint: a VM id and a service id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HvSockAddr {
    /// The VM, or a well-known id.
    pub vm: ServiceId,
    /// The service.
    pub service: ServiceId,
}

/// The tail of the **optional** port template, in wire order: `-facb-11e6-bd58-64006a7986d3` after a port printed as
/// eight hex digits. Used by Linux guests; **absent from the Windows guest's `hvsocket.sys`** (findings section 5), so
/// it is unconfirmed for Windows and a Windows service id need not follow it.
const TEMPLATE_TAIL: [u8; 12] = [
    0xcb, 0xfa, 0xe6, 0x11, 0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3,
];

/// The service id the optional template gives to `port` (`<port as 8 hex digits>-facb-11e6-bd58-64006a7986d3`).
/// **Optional and unconfirmed for Windows guests.** Every `u32` maps.
#[must_use]
pub fn port_to_service_id(port: u32) -> ServiceId {
    let mut b = [0u8; SERVICE_ID_LEN];
    b[..4].copy_from_slice(&port.to_le_bytes());
    b[4..].copy_from_slice(&TEMPLATE_TAIL);
    ServiceId(b)
}

/// The port of a service id that follows the optional template, or `None` for any other id (which is the normal case
/// for a Windows service). **Optional and unconfirmed for Windows guests.**
#[must_use]
pub fn service_id_to_port(id: ServiceId) -> Option<u32> {
    if id.0[4..] != TEMPLATE_TAIL {
        return None;
    }
    Some(u32::from_le_bytes([id.0[0], id.0[1], id.0[2], id.0[3]]))
}

/// Largest ring budget a configuration may ask for (the host's choice).
pub const MAX_RING: usize = 16 * 1024 * 1024;
/// Default byte budget of one direction (the host's choice, not an observed ring size).
pub const DEFAULT_RING: usize = 64 * 1024;
/// Default largest single data event (the host's choice, not an observed limit).
pub const DEFAULT_MAX_DATA: usize = 16 * 1024;

/// Budgets of one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvConfig {
    /// Bytes the host may have in flight to the peer (the free space of the host's send ring).
    pub tx_ring: usize,
    /// Bytes the peer may have in flight to the host before the host reads them.
    pub rx_ring: usize,
    /// Largest `Data` event the peer may send; bigger is a violation. `[unc]`: the real packet limit is not known.
    pub max_data: usize,
}

impl Default for HvConfig {
    fn default() -> Self {
        Self {
            tx_ring: DEFAULT_RING,
            rx_ring: DEFAULT_RING,
            max_data: DEFAULT_MAX_DATA,
        }
    }
}

impl HvConfig {
    /// A configuration; each ring must be in `1..=`[`MAX_RING`] and `max_data` in `1..=rx_ring`.
    ///
    /// # Errors
    /// [`HvError::BadConfig`] otherwise.
    pub fn new(tx_ring: usize, rx_ring: usize, max_data: usize) -> Result<Self, HvError> {
        let ok = (1..=MAX_RING).contains(&tx_ring)
            && (1..=MAX_RING).contains(&rx_ring)
            && (1..=rx_ring).contains(&max_data);
        if ok {
            Ok(Self {
                tx_ring,
                rx_ring,
                max_data,
            })
        } else {
            Err(HvError::BadConfig)
        }
    }
}

/// Which side of a half-closed connection has finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Half {
    /// The host will send no more; the peer may still send.
    LocalDone,
    /// The peer will send no more; the host may still send.
    PeerDone,
}

/// Why a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Both sides closed gracefully. Bytes the peer sent are still readable.
    Clean,
    /// The peer closed abruptly, or went away before the connection opened.
    Reset,
    /// The host cancelled it.
    Cancelled,
    /// The connect request got no result in time.
    Timeout,
    /// The peer broke the protocol (out of order, oversize, over budget); the host reset it.
    Violation,
}

/// Where a connection is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Created, nothing seen yet.
    New,
    /// The channel was offered.
    Offered,
    /// The connect request is out, no result yet.
    Connecting,
    /// Data flows both ways.
    Open,
    /// One direction has ended.
    HalfClosed(Half),
    /// Over; absorbing.
    Closed(Cause),
    /// The peer refused the connection; absorbing.
    Refused,
}

impl State {
    /// True for [`State::Closed`] and [`State::Refused`], from which nothing changes.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Closed(_) | Self::Refused)
    }
}

/// An input to the state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// The channel offer for this connection.
    Offer,
    /// A connect request was sent or seen. Its message layout is not modelled `[unc]`.
    ConnectRequest,
    /// The connect result arrived.
    ConnectResult {
        /// True when the peer accepted.
        accepted: bool,
    },
    /// Bytes from the peer.
    Data(&'a [u8]),
    /// The peer closed.
    Close {
        /// True for a graceful close (no more data from the peer); false for an abrupt one.
        graceful: bool,
    },
    /// The host cancels.
    Cancel,
    /// The caller's connect timer fired.
    Timeout,
}

/// [`Event`] without its payload, for errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// [`Event::Offer`].
    Offer,
    /// [`Event::ConnectRequest`].
    ConnectRequest,
    /// [`Event::ConnectResult`].
    ConnectResult,
    /// [`Event::Data`].
    Data,
    /// [`Event::Close`].
    Close,
    /// [`Event::Cancel`].
    Cancel,
    /// [`Event::Timeout`].
    Timeout,
}

impl Event<'_> {
    /// The kind of this event.
    #[must_use]
    pub fn kind(&self) -> EventKind {
        match self {
            Self::Offer => EventKind::Offer,
            Self::ConnectRequest => EventKind::ConnectRequest,
            Self::ConnectResult { .. } => EventKind::ConnectResult,
            Self::Data(_) => EventKind::Data,
            Self::Close { .. } => EventKind::Close,
            Self::Cancel => EventKind::Cancel,
            Self::Timeout => EventKind::Timeout,
        }
    }
}

/// A refused event or call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvError {
    /// The event is not legal in this state. The connection was reset ([`Cause::Violation`]).
    OutOfOrder {
        /// The event.
        event: EventKind,
        /// The state it arrived in.
        state: State,
    },
    /// Data bigger than [`HvConfig::max_data`]. The connection was reset.
    Oversize {
        /// Bytes sent.
        len: usize,
        /// The cap.
        max: usize,
    },
    /// Data that does not fit the receive budget. The connection was reset.
    Overrun {
        /// Bytes sent.
        len: usize,
        /// Free budget.
        free: usize,
    },
    /// The connection is already over; nothing changed.
    AlreadyClosed(EventKind),
    /// A local call in a state that does not allow it; nothing changed.
    NotOpen,
    /// A local write after the local side shut down; nothing changed.
    WriteShut,
    /// An invalid [`HvConfig`].
    BadConfig,
}

impl HvError {
    /// True when the error reset the connection (the peer broke the protocol).
    #[must_use]
    pub fn is_violation(&self) -> bool {
        matches!(
            self,
            Self::OutOfOrder { .. } | Self::Oversize { .. } | Self::Overrun { .. }
        )
    }
}

impl fmt::Display for HvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfOrder { event, state } => write!(f, "{event:?} is not legal in {state:?}"),
            Self::Oversize { len, max } => write!(f, "data of {len} bytes exceeds {max}"),
            Self::Overrun { len, free } => write!(f, "data of {len} bytes exceeds the {free} free"),
            Self::AlreadyClosed(e) => write!(f, "{e:?} on a connection that is over"),
            Self::NotOpen => f.write_str("the connection is not open"),
            Self::WriteShut => f.write_str("the local side already shut down"),
            Self::BadConfig => f.write_str("invalid budget configuration"),
        }
    }
}

impl std::error::Error for HvError {}

/// Counters of one connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnStats {
    /// Bytes accepted from the peer.
    pub bytes_in: u64,
    /// Bytes the local side queued toward the peer.
    pub bytes_out: u64,
    /// Local writes that took fewer bytes than offered because the budget was full.
    pub short_writes: u64,
    /// Zero-length data events (ignored).
    pub empty_data: u64,
    /// Peer protocol violations (at most one: the first resets the connection).
    pub violations: u64,
    /// Most bytes ever queued toward the peer.
    pub peak_tx: usize,
    /// Most bytes ever held from the peer.
    pub peak_rx: usize,
}

/// One connection's state machine with bounded buffers.
///
/// Peer events go through [`HvConn::on_event`]. The local side uses [`HvConn::write`], [`HvConn::read`] and
/// [`HvConn::shutdown`]. The peer's ring consumption is [`HvConn::take_tx`], which frees send budget. Nothing
/// allocates more than the two budgets.
#[derive(Debug)]
pub struct HvConn {
    cfg: HvConfig,
    state: State,
    tx: VecDeque<u8>,
    rx: VecDeque<u8>,
    stats: ConnStats,
}

impl HvConn {
    /// A connection in [`State::New`].
    #[must_use]
    pub fn new(cfg: HvConfig) -> Self {
        Self {
            cfg,
            state: State::New,
            tx: VecDeque::new(),
            rx: VecDeque::new(),
            stats: ConnStats::default(),
        }
    }

    /// The state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> ConnStats {
        self.stats
    }

    /// The budgets.
    #[must_use]
    pub fn config(&self) -> HvConfig {
        self.cfg
    }

    /// Bytes the local side may still queue toward the peer.
    #[must_use]
    pub fn tx_free(&self) -> usize {
        self.cfg.tx_ring - self.tx.len()
    }

    /// Bytes the peer may still send before the local side reads.
    #[must_use]
    pub fn rx_free(&self) -> usize {
        self.cfg.rx_ring - self.rx.len()
    }

    /// Bytes queued toward the peer and not yet taken.
    #[must_use]
    pub fn tx_pending(&self) -> usize {
        self.tx.len()
    }

    /// Bytes from the peer not yet read.
    #[must_use]
    pub fn rx_pending(&self) -> usize {
        self.rx.len()
    }

    /// True when the local reader has seen everything: nothing buffered and the peer is done (graceful).
    #[must_use]
    pub fn at_eof(&self) -> bool {
        self.rx.is_empty()
            && matches!(
                self.state,
                State::HalfClosed(Half::PeerDone) | State::Closed(Cause::Clean)
            )
    }

    fn close(&mut self, cause: Cause) {
        self.state = State::Closed(cause);
        if cause != Cause::Clean {
            // A clean close keeps both buffers: the host can still read what the peer sent and the peer can still
            // take what the host queued before it shut down.
            self.tx.clear();
            self.rx.clear();
        }
    }

    fn violate(&mut self, err: HvError) -> HvError {
        self.stats.violations += 1;
        self.close(Cause::Violation);
        err
    }

    /// Apply one peer or timer event.
    ///
    /// A connection that is over refuses every event with [`HvError::AlreadyClosed`] and does not change. Any other
    /// refusal ([`HvError::is_violation`]) resets the connection with [`Cause::Violation`].
    ///
    /// # Errors
    /// As described above.
    pub fn on_event(&mut self, ev: Event<'_>) -> Result<(), HvError> {
        let kind = ev.kind();
        if self.state.is_terminal() {
            return Err(HvError::AlreadyClosed(kind));
        }
        let state = self.state;
        match (state, ev) {
            (State::New, Event::Offer) => self.state = State::Offered,
            (State::Offered, Event::ConnectRequest) => self.state = State::Connecting,
            (State::Connecting, Event::ConnectResult { accepted: true }) => {
                self.state = State::Open;
            }
            (State::Connecting, Event::ConnectResult { accepted: false }) => {
                self.state = State::Refused;
                self.tx.clear();
                self.rx.clear();
            }
            (State::Open | State::HalfClosed(Half::LocalDone), Event::Data(d)) => {
                return self.accept_data(d);
            }
            (State::Open, Event::Close { graceful: true }) => {
                self.state = State::HalfClosed(Half::PeerDone);
            }
            (State::HalfClosed(Half::LocalDone), Event::Close { graceful: true }) => {
                self.close(Cause::Clean);
            }
            (
                State::Open
                | State::HalfClosed(_)
                | State::New
                | State::Offered
                | State::Connecting,
                Event::Close { graceful: false },
            )
            | (State::New | State::Offered | State::Connecting, Event::Close { graceful: true }) => {
                self.close(Cause::Reset);
            }
            (_, Event::Cancel) => self.close(Cause::Cancelled),
            (State::New | State::Offered | State::Connecting, Event::Timeout) => {
                self.close(Cause::Timeout);
            }
            // A timer that fires after the result is stale and harmless.
            (State::Open | State::HalfClosed(_), Event::Timeout) => {}
            _ => {
                return Err(self.violate(HvError::OutOfOrder { event: kind, state }));
            }
        }
        Ok(())
    }

    fn accept_data(&mut self, d: &[u8]) -> Result<(), HvError> {
        if d.is_empty() {
            self.stats.empty_data += 1;
            return Ok(());
        }
        if d.len() > self.cfg.max_data {
            let err = HvError::Oversize {
                len: d.len(),
                max: self.cfg.max_data,
            };
            return Err(self.violate(err));
        }
        let free = self.rx_free();
        if d.len() > free {
            let err = HvError::Overrun { len: d.len(), free };
            return Err(self.violate(err));
        }
        self.rx.extend(d);
        self.stats.bytes_in += d.len() as u64;
        self.stats.peak_rx = self.stats.peak_rx.max(self.rx.len());
        Ok(())
    }

    /// Queue bytes toward the peer. Returns how many fit in the send budget; 0 means the ring is full for now.
    /// Writes are accepted while the connection is still opening (they wait in the budget).
    ///
    /// # Errors
    /// [`HvError::NotOpen`] in [`State::New`], [`HvError::WriteShut`] after [`HvConn::shutdown`] and
    /// [`HvError::AlreadyClosed`] when the connection is over.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, HvError> {
        match self.state {
            State::New => return Err(HvError::NotOpen),
            State::HalfClosed(Half::LocalDone) => return Err(HvError::WriteShut),
            State::Closed(_) | State::Refused => {
                return Err(HvError::AlreadyClosed(EventKind::Data));
            }
            State::Offered
            | State::Connecting
            | State::Open
            | State::HalfClosed(Half::PeerDone) => {}
        }
        let n = data.len().min(self.tx_free());
        if n < data.len() {
            self.stats.short_writes += 1;
        }
        self.tx.extend(&data[..n]);
        self.stats.bytes_out += n as u64;
        self.stats.peak_tx = self.stats.peak_tx.max(self.tx.len());
        Ok(n)
    }

    /// The peer consumes up to `max` queued bytes, freeing send budget. Nothing is delivered before the connection
    /// is open, or after it ended other than cleanly.
    pub fn take_tx(&mut self, max: usize) -> Vec<u8> {
        match self.state {
            State::Open | State::HalfClosed(_) | State::Closed(Cause::Clean) => {
                let n = max.min(self.tx.len());
                self.tx.drain(..n).collect()
            }
            _ => Vec::new(),
        }
    }

    /// Read up to `max` bytes from the peer, freeing receive budget. Bytes survive a clean close only.
    pub fn read(&mut self, max: usize) -> Vec<u8> {
        let n = max.min(self.rx.len());
        self.rx.drain(..n).collect()
    }

    /// Half close of the local side. Idempotent. After the peer has closed gracefully this completes the clean close.
    ///
    /// # Errors
    /// [`HvError::NotOpen`] unless the connection is open or half closed; [`HvError::AlreadyClosed`] when over.
    pub fn shutdown(&mut self) -> Result<(), HvError> {
        match self.state {
            State::Open => self.state = State::HalfClosed(Half::LocalDone),
            State::HalfClosed(Half::LocalDone) => {}
            State::HalfClosed(Half::PeerDone) => self.close(Cause::Clean),
            State::Closed(_) | State::Refused => {
                return Err(HvError::AlreadyClosed(EventKind::Close));
            }
            State::New | State::Offered | State::Connecting => return Err(HvError::NotOpen),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
