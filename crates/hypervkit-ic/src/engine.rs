//! The periodic integration-component engine: a pure, deterministic state machine. No threads, no sleeping, no clock of
//! its own. The caller feeds it time (`now_ms`, a monotonic millisecond count it chooses), the packets the guest sent and a
//! [`ClockSource`], and drains explicit [`Event`]s: packets to send, guest-state changes, harvested KVP pools and outcomes.
//!
//! What it schedules, per service channel (a channel exists once the caller has recorded its negotiated versions with
//! [`IcEngine::set_negotiated`]; replies for any other service are counted and dropped):
//!
//! - **Heartbeat**: a request every `heartbeat_interval_ms` with the sequence rule of [`heartbeat::next_seq`] (Windows
//!   steps by 2 and never uses 0, `docs/ghidra-icsvc-findings.md` section 4). A request still unanswered when the next one
//!   is due is a miss; `heartbeat_miss_limit` misses in a row declare the guest [`GuestState::Unresponsive`], and the next
//!   valid reply [`GuestState::Recovered`]. The first valid reply is [`GuestState::Responsive`].
//! - **Time sync**: one sample at the first tick and one every `timesync_interval_ms`. A sample whose reference time is
//!   not strictly above the previous one sent (the host clock went backwards) is skipped, and, when the caller supplied
//!   the guest's reference counter with [`IcEngine::set_guest_reference_time`], so is one whose reference time is not
//!   strictly below it (the Windows guest drops it, findings section 5). The flags are [`timesync::FLAG_SYNC`] only when
//!   the caller allowed a clock step ([`EngineConfig::allow_clock_step`]), otherwise [`timesync::FLAG_SAMPLE`].
//! - **KVP**: a harvest at the first tick and every `kvp_harvest_interval_ms`: for each pool 0 to 3 an enumerate request at
//!   index 0, 1, 2, ... until the header status `0x80070103` (a pool is capped at [`MAX_ITEMS_PER_POOL`](crate::MAX_ITEMS_PER_POOL) items and
//!   reported `truncated`). Host-side set and delete of the two settable pools (0 and 3) go through [`IcEngine::kvp_set`]
//!   and [`IcEngine::kvp_delete`] with at most [`EngineConfig::max_pending_kvp`] requests in flight.
//! - **Shutdown**: one request ([`IcEngine::request_shutdown`]); the outcome is [`ShutdownOutcome::Accepted`] (status 0),
//!   [`ShutdownOutcome::Refused`] (any other status) or [`ShutdownOutcome::Timeout`].
//!
//! **Host-shaped behaviours (opt-in).** [`HostPolicy`] (a field of [`EngineConfig`], all off by default, and ignored
//! unless the profile is [`IcProfile::WindowsShaped`]) switches on what `docs/ic-host-side-ghidra-2026-12-20.md` read from
//! the named host binaries; every item is **from decompile, no Windows guest run**: a heartbeat timeout of 1, 2, 4, 8 and
//! 16 s with a disconnect on a non-timeout failure ([`Event::Disconnect`]), a first time sample with
//! [`timesync::FLAG_SYNC`], the 28-byte sample below message version 4.0, KVP pools 0 and 3 pushed after the negotiation
//! with the host's per-operation timeouts, the shutdown version gate and constants, the host's strict receive path and
//! first transaction id 1. The engine reads no clock for any of them: the timeouts are values it reports
//! ([`IcEngine::heartbeat_timeout_ms`], [`IcEngine::kvp_timeout_ms`]).
//!
//! An interval of 0 never loops: for the heartbeat it disables the cadence, for time sync and KVP it keeps only the first
//! run. Time that goes backwards is clamped to the last value seen and counted. The event queue holds at most
//! [`EngineConfig::max_events`] events; an event that does not fit is dropped and counted in
//! [`EngineStats::events_dropped`], never silently. **No guest has run against this engine**; the timings and the
//! `Unresponsive` threshold are the host's choice (`docs/windows-guest-services-plan.md` R3), not observed values.

#![allow(clippy::cast_possible_truncation)] // as in `proto`: the sizes are fixed wire sizes

use std::collections::{BTreeMap, VecDeque};

use crate::KvpStore;
use crate::proto::kvp::{self, EnumerateReply};
use crate::proto::{
    IcError, IcHeader, IcProfile, IcVersions, heartbeat, parse_packet, parse_packet_strict,
    shutdown, split_packets, timesync, write_packet,
};
use timesync::ClockSource;

/// The services the engine drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Service {
    /// Heartbeat (type 1).
    Heartbeat,
    /// Time synchronisation (type 4).
    TimeSync,
    /// Key-value exchange (type 2).
    Kvp,
    /// Shutdown (type 3).
    Shutdown,
}

impl Service {
    /// Every service, in index order.
    pub const ALL: [Self; 4] = [Self::Heartbeat, Self::TimeSync, Self::Kvp, Self::Shutdown];

    const fn index(self) -> usize {
        match self {
            Self::Heartbeat => 0,
            Self::TimeSync => 1,
            Self::Kvp => 2,
            Self::Shutdown => 3,
        }
    }

    /// The IC message type of the service.
    #[must_use]
    pub const fn message_type(self) -> u16 {
        match self {
            Self::Heartbeat => heartbeat::MESSAGE_TYPE,
            Self::TimeSync => timesync::MESSAGE_TYPE,
            Self::Kvp => kvp::MESSAGE_TYPE,
            Self::Shutdown => shutdown::MESSAGE_TYPE,
        }
    }
}

/// The host-shaped behaviours of `docs/ic-host-side-ghidra-2026-12-20.md` section 6, one switch each. **All off by default**
/// ([`Self::OFF`]), and every switch is ignored unless [`EngineConfig::profile`] is [`IcProfile::WindowsShaped`], so a
/// Linux-profile engine never changes. Every behaviour is from decompile of the host binaries; no Windows guest has run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent switches, one per documented behaviour
pub struct HostPolicy {
    /// Per-request heartbeat timeout with back-off (1, 2, 4, ... s, at most `miss_limit - 1` doublings), a request only
    /// after the previous one finished, no disconnect on a timeout or a wrong sequence, and
    /// [`Event::Disconnect`] on a bad status, an oversized or short reply or an unparseable packet.
    pub heartbeat_backoff: bool,
    /// The first time sample after a negotiation carries [`timesync::FLAG_SYNC`] (the guest steps its clock: owner
    /// question W15); later samples carry [`timesync::FLAG_SAMPLE`] (or SYNC when `allow_clock_step`).
    pub timesync_first_sample_syncs: bool,
    /// For a negotiated time-sync message version below 4.0 send the 28-byte sample instead of failing the build.
    pub timesync_below4_samples: bool,
    /// After the KVP negotiation push the staged items of pool 0, then pool 3 ([`IcEngine::stage_host_item`]); the timer
    /// harvest is off and [`IcEngine::request_harvest`] is the way to read the guest's pools.
    pub kvp_push: bool,
    /// KVP waits 750 ms for an enumerate and 2 000 ms for a set or delete instead of `kvp_reply_timeout_ms`.
    pub kvp_op_timeouts: bool,
    /// A shutdown request carries the host's constant reason and timeout, restart needs message version 3.1 and hibernate
    /// 3.2 ([`IcError::Unsupported`] below), and a reply status that is neither zero nor negative reads as `0x80004005`.
    pub shutdown_host_shape: bool,
    /// Receive path of the host: [`parse_packet_strict`] and [`split_packets`] (several IC messages in one read).
    pub strict_receive: bool,
    /// The first transaction id is 1, as the host's counter gives.
    pub txn_from_one: bool,
    /// The host's negotiation timing: the request goes out the moment a channel opens and again after 60 s without a reply.
    /// The engine does not read it; the channels the monitor builds do (`IcChannel::with_immediate_negotiation`, read
    /// through [`IcEngine::policy`]).
    pub immediate_negotiation: bool,
}

impl HostPolicy {
    /// Everything off: the engine as it was before the policy existed.
    pub const OFF: Self = Self {
        heartbeat_backoff: false,
        timesync_first_sample_syncs: false,
        timesync_below4_samples: false,
        kvp_push: false,
        kvp_op_timeouts: false,
        shutdown_host_shape: false,
        strict_receive: false,
        txn_from_one: false,
        immediate_negotiation: false,
    };
    /// Everything on.
    pub const HOST: Self = Self {
        heartbeat_backoff: true,
        timesync_first_sample_syncs: true,
        timesync_below4_samples: true,
        kvp_push: true,
        kvp_op_timeouts: true,
        shutdown_host_shape: true,
        strict_receive: true,
        txn_from_one: true,
        immediate_negotiation: true,
    };

    /// The switches that apply to `profile`: [`Self::OFF`] for [`IcProfile::LinuxObserved`].
    #[must_use]
    pub const fn for_profile(self, profile: IcProfile) -> Self {
        match profile {
            IcProfile::LinuxObserved => Self::OFF,
            IcProfile::WindowsShaped => self,
        }
    }
}

/// Which KVP operation a timeout belongs to ([`IcEngine::kvp_timeout_ms`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvpOp {
    /// An enumerate request.
    Enumerate,
    /// A set request.
    Set,
    /// A delete request.
    Delete,
}

/// Knobs of the engine. Every time is in milliseconds of the caller's clock. Defaults are the host's choice, not observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineConfig {
    /// Which guest the packets are shaped for.
    pub profile: IcProfile,
    /// Heartbeat period; 0 disables the heartbeat.
    pub heartbeat_interval_ms: u64,
    /// Misses in a row that make the guest unresponsive (0 is treated as 1).
    pub heartbeat_miss_limit: u32,
    /// Time-sync period; 0 sends the first sample only.
    pub timesync_interval_ms: u64,
    /// Whether a sample may carry [`timesync::FLAG_SYNC`] (the guest steps its clock). Off by default.
    pub allow_clock_step: bool,
    /// KVP harvest period; 0 harvests once.
    pub kvp_harvest_interval_ms: u64,
    /// How long a KVP request waits for its reply (0 is treated as 1).
    pub kvp_reply_timeout_ms: u64,
    /// How long the shutdown request waits for its reply (0 is treated as 1).
    pub shutdown_timeout_ms: u64,
    /// Most events the queue holds before new ones are dropped and counted (0 is treated as 1).
    pub max_events: usize,
    /// Most host-side KVP set or delete requests in flight (0 means none are accepted).
    pub max_pending_kvp: usize,
    /// The opt-in host-shaped behaviours; [`HostPolicy::OFF`] by default.
    pub host_policy: HostPolicy,
}

impl EngineConfig {
    /// The Windows-shaped engine with every [`HostPolicy`] switch on and the host's cadences: heartbeat every 2 s with
    /// a miss limit of 5, time sync every 5 s ([`timesync::HOST_INTERVAL_MS`]). The KVP timer harvest is off under the
    /// policy. Values from decompile of the host binaries; no Windows guest has run.
    #[must_use]
    pub fn windows_host() -> Self {
        Self {
            profile: IcProfile::WindowsShaped,
            heartbeat_interval_ms: heartbeat::HOST_INTERVAL_MS,
            heartbeat_miss_limit: heartbeat::HOST_MISS_LIMIT,
            timesync_interval_ms: timesync::HOST_INTERVAL_MS,
            host_policy: HostPolicy::HOST,
            ..Self::default()
        }
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            profile: IcProfile::WindowsShaped,
            heartbeat_interval_ms: 2_000,
            heartbeat_miss_limit: 5,
            timesync_interval_ms: 30_000,
            allow_clock_step: false,
            kvp_harvest_interval_ms: 60_000,
            kvp_reply_timeout_ms: 5_000,
            shutdown_timeout_ms: 60_000,
            max_events: 256,
            max_pending_kvp: 16,
            host_policy: HostPolicy::OFF,
        }
    }
}

/// A change in what the engine believes about the guest, from the heartbeat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestState {
    /// The first valid heartbeat reply.
    Responsive,
    /// `heartbeat_miss_limit` heartbeats in a row went unanswered.
    Unresponsive,
    /// A valid reply after [`Self::Unresponsive`].
    Recovered,
}

/// Why a time sample was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// The reference time did not advance past the last sample sent (the clock went backwards or stood still).
    ClockBackwards,
    /// The reference time is not strictly below the guest's reference counter, so the guest would drop it.
    ReferenceNotBelowGuest,
}

/// Something that happened on the time-sync channel (the send itself is an [`Event::Send`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeSyncEvent {
    /// A sample was due and not sent.
    Skipped(SkipReason),
    /// The guest echoed the outstanding sample.
    Acknowledged,
    /// The next sample came due with the previous one still unanswered.
    Unanswered,
}

/// Why a harvest stopped before every pool was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbortReason {
    /// No reply within `kvp_reply_timeout_ms`.
    Timeout,
    /// A reply status other than OK or no-more-items.
    Status(u32),
    /// A reply that did not parse as an enumerate reply.
    Malformed,
    /// The request could not be built.
    Codec(IcError),
}

/// Something that happened on the KVP channel besides a harvested pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvpEvent {
    /// A host-side set was answered.
    SetAnswered {
        /// Pool.
        pool: u8,
        /// Header status of the reply.
        status: u32,
    },
    /// A host-side delete was answered.
    DeleteAnswered {
        /// Pool.
        pool: u8,
        /// Header status of the reply.
        status: u32,
    },
    /// A host-side set or delete got no reply in time.
    RequestTimedOut {
        /// Pool.
        pool: u8,
    },
    /// A harvest stopped at `pool`.
    HarvestAborted {
        /// The pool being read.
        pool: u8,
        /// Why.
        reason: AbortReason,
    },
}

/// What the guest did with the one shutdown request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// Reply status 0.
    Accepted,
    /// Any other reply status.
    Refused(u32),
    /// No reply within `shutdown_timeout_ms`.
    Timeout,
}

/// Why the engine asks for a channel to be disconnected and negotiated again ([`Event::Disconnect`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisconnectReason {
    /// A reply carrying a non-zero header status.
    BadStatus(u32),
    /// A reply longer than the host's 16-byte reply buffer.
    OversizedReply,
    /// A reply too short to read, or a packet on the channel that did not parse while a request was waiting.
    BadReply,
}

/// One output of the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Write this whole IC packet (header then payload) to the service's channel.
    Send {
        /// The channel.
        service: Service,
        /// The packet.
        packet: Vec<u8>,
    },
    /// The heartbeat state changed.
    GuestState(GuestState),
    /// Time-sync news.
    TimeSync(TimeSyncEvent),
    /// One pool was read to its end (or to the item cap).
    Harvested {
        /// The pool, 0 to 3.
        pool: u8,
        /// Its items in the guest's enumeration order.
        items: Vec<EnumerateReply>,
        /// True when the pool had more than [`MAX_ITEMS_PER_POOL`](crate::MAX_ITEMS_PER_POOL) items and the rest were not read.
        truncated: bool,
    },
    /// KVP news.
    Kvp(KvpEvent),
    /// The shutdown request ended.
    Outcome(ShutdownOutcome),
    /// A heartbeat request got no reply within its timeout ([`HostPolicy::heartbeat_backoff`]). A timeout does not disconnect.
    HeartbeatTimeout {
        /// The timeout that expired, in milliseconds ([`heartbeat::timeout_ms`] of the back-off level it was sent at).
        timeout_ms: u64,
        /// Consecutive failures now.
        misses: u32,
    },
    /// The host would disconnect `service` here and negotiate again: the engine has forgotten the service's versions and
    /// its outstanding request, and the caller must send a new negotiation request and call
    /// [`IcEngine::set_negotiated`] with the result.
    Disconnect {
        /// The channel.
        service: Service,
        /// Why.
        reason: DisconnectReason,
    },
    /// A request the engine wanted to send could not be built.
    Fault {
        /// The channel.
        service: Service,
        /// Why.
        error: IcError,
    },
}

/// Why a caller's request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineError {
    /// The service has no negotiated versions.
    NotNegotiated,
    /// The pool is not settable (only 0 and 3 are).
    PoolNotSettable,
    /// The pending-request table is full.
    QueueFull,
    /// A shutdown was already requested.
    AlreadyRequested,
    /// The codec refused the request.
    Codec(IcError),
}

/// Counters of everything the engine dropped or ignored; all saturate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Events that did not fit in the queue.
    pub events_dropped: u64,
    /// Packets that did not parse, or whose type belongs to another service.
    pub bad_packets: u64,
    /// Packets for a service with no negotiated versions.
    pub not_negotiated: u64,
    /// Packets that are requests, not replies.
    pub unexpected_requests: u64,
    /// Replies matching no pending request (duplicates, late or invented transaction ids).
    pub unexpected_replies: u64,
    /// Replies that matched a request but failed its checks (wrong sequence, size, index or content).
    pub bad_replies: u64,
    /// Times `now_ms` went backwards and was clamped.
    pub time_regressions: u64,
    /// Heartbeats that went unanswered.
    pub heartbeat_misses: u64,
    /// Time samples skipped.
    pub timesync_skipped: u64,
    /// Pools cut at the item cap.
    pub harvest_truncated: u64,
    /// Items the host-side or harvest store refused.
    pub store_refused: u64,
    /// Times a channel was disconnected for a renegotiation ([`Event::Disconnect`]).
    pub disconnects: u64,
}

/// A host-side request waiting for its reply.
#[derive(Clone, Debug)]
enum KvpPending {
    Enumerate {
        pool: u8,
        index: u32,
    },
    Set {
        pool: u8,
        value_type: u32,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        pool: u8,
        key: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
struct Harvest {
    pool: u8,
    items: Vec<EnumerateReply>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HbStatus {
    Unknown,
    Responsive,
    Unresponsive,
}

#[derive(Clone, Copy, Debug)]
struct HbOutstanding {
    txn: u8,
    seq: u64,
    sent: u64,
}

/// A host item waiting to be pushed to the guest ([`HostPolicy::kvp_push`]).
#[derive(Clone, Debug)]
struct StagedItem {
    pool: u8,
    value_type: u32,
    key: Vec<u8>,
    value: Vec<u8>,
}

/// The engine. See the module note.
#[derive(Debug)]
pub struct IcEngine {
    cfg: EngineConfig,
    negotiated: [Option<IcVersions>; 4],
    events: VecDeque<Event>,
    stats: EngineStats,
    last_now: u64,
    next_txn: u8,
    guest_reference: Option<u64>,
    // heartbeat
    hb_due: u64,
    hb_last_seq: Option<u64>,
    hb_out: Option<HbOutstanding>,
    hb_missed: u32,
    hb_status: HbStatus,
    hb_backoff: u32,
    /// When the host last lost the heartbeat service to a disconnect (or last counted a miss for it) and has heard
    /// nothing since: each timeout of the back-off counts a miss, until the guest is declared unresponsive.
    hb_lost: Option<u64>,
    // time sync
    ts_due: u64,
    ts_last_reference: Option<u64>,
    ts_out: Option<u8>,
    ts_sync_pending: bool,
    // kvp
    kvp_due: u64,
    kvp_staged: Vec<StagedItem>,
    kvp_push_queue: VecDeque<StagedItem>,
    kvp_pending: BTreeMap<u8, (KvpPending, u64)>,
    harvest: Option<Harvest>,
    harvest_store: KvpStore,
    host_store: KvpStore,
    // shutdown
    sd_out: Option<(u8, u64)>,
    sd_outcome: Option<ShutdownOutcome>,
}

impl IcEngine {
    /// An engine with no channel negotiated.
    #[must_use]
    pub fn new(cfg: EngineConfig) -> Self {
        Self {
            cfg,
            negotiated: [None; 4],
            events: VecDeque::new(),
            stats: EngineStats::default(),
            last_now: 0,
            next_txn: u8::from(cfg.host_policy.for_profile(cfg.profile).txn_from_one),
            guest_reference: None,
            hb_due: 0,
            hb_last_seq: None,
            hb_out: None,
            hb_missed: 0,
            hb_status: HbStatus::Unknown,
            hb_backoff: 0,
            hb_lost: None,
            ts_due: 0,
            ts_last_reference: None,
            ts_out: None,
            ts_sync_pending: false,
            kvp_due: 0,
            kvp_staged: Vec::new(),
            kvp_push_queue: VecDeque::new(),
            kvp_pending: BTreeMap::new(),
            harvest: None,
            harvest_store: KvpStore::new(),
            host_store: KvpStore::new(),
            sd_out: None,
            sd_outcome: None,
        }
    }

    /// Records the versions a service negotiated; its schedule starts at the next tick. Calling it again for a service
    /// replaces the versions and forgets that service's outstanding request.
    pub fn set_negotiated(&mut self, service: Service, versions: IcVersions) {
        self.negotiated[service.index()] = Some(versions);
        if service == Service::Heartbeat {
            self.hb_lost = None;
        }
        let policy = self.policy();
        match service {
            Service::Heartbeat => {
                self.hb_out = None;
                if policy.heartbeat_backoff {
                    // The host sends its first request at once after a negotiation.
                    self.hb_due = 0;
                }
            }
            Service::TimeSync => {
                self.ts_out = None;
                self.ts_sync_pending = policy.timesync_first_sample_syncs;
            }
            Service::Kvp => {
                self.kvp_pending.clear();
                self.harvest = None;
                if policy.kvp_push {
                    let mut queue: Vec<StagedItem> = Vec::new();
                    for pool in [0u8, 3] {
                        queue.extend(self.kvp_staged.iter().filter(|i| i.pool == pool).cloned());
                    }
                    self.kvp_push_queue = queue.into();
                    // No timer harvest: the next harvest is the caller's `request_harvest`.
                    self.kvp_due = u64::MAX;
                }
            }
            Service::Shutdown => {}
        }
    }

    /// The [`HostPolicy`] in force: the configured one for a Windows-shaped engine, [`HostPolicy::OFF`] otherwise.
    #[must_use]
    pub const fn policy(&self) -> HostPolicy {
        self.cfg.host_policy.for_profile(self.cfg.profile)
    }

    /// The back-off level of the heartbeat timeout ([`HostPolicy::heartbeat_backoff`]; 0 otherwise).
    #[must_use]
    pub const fn heartbeat_backoff(&self) -> u32 {
        self.hb_backoff
    }

    /// The timeout the next (or the outstanding) heartbeat request has, in milliseconds: [`heartbeat::timeout_ms`] of the
    /// back-off level. A value the engine reports; it reads no clock.
    #[must_use]
    pub const fn heartbeat_timeout_ms(&self) -> u64 {
        heartbeat::timeout_ms(self.hb_backoff)
    }

    /// How long a KVP request of `op` waits for its reply: the host's 750 ms (enumerate) or 2 000 ms (set, delete) under
    /// [`HostPolicy::kvp_op_timeouts`], else `kvp_reply_timeout_ms` (0 read as 1).
    #[must_use]
    pub const fn kvp_timeout_ms(&self, op: KvpOp) -> u64 {
        if self.policy().kvp_op_timeouts {
            match op {
                KvpOp::Enumerate => kvp::HOST_ENUMERATE_TIMEOUT_MS,
                KvpOp::Set | KvpOp::Delete => kvp::HOST_SET_DELETE_TIMEOUT_MS,
            }
        } else if self.cfg.kvp_reply_timeout_ms == 0 {
            1
        } else {
            self.cfg.kvp_reply_timeout_ms
        }
    }

    fn kvp_timeout_of(&self, pending: &KvpPending) -> u64 {
        self.kvp_timeout_ms(match pending {
            KvpPending::Enumerate { .. } => KvpOp::Enumerate,
            KvpPending::Set { .. } => KvpOp::Set,
            KvpPending::Delete { .. } => KvpOp::Delete,
        })
    }

    /// Stages an item of pool 0 or 3 to be pushed to the guest after the next KVP negotiation ([`HostPolicy::kvp_push`]);
    /// without the policy it is kept and never sent. At most [`MAX_ITEMS_PER_POOL`](crate::MAX_ITEMS_PER_POOL) per pool.
    ///
    /// # Errors
    /// [`EngineError::PoolNotSettable`], [`EngineError::Codec`] for an item the codec would refuse,
    /// [`EngineError::QueueFull`] at the cap.
    pub fn stage_host_item(
        &mut self,
        pool: u8,
        value_type: u32,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), EngineError> {
        if !kvp::is_settable_pool(pool) {
            return Err(EngineError::PoolNotSettable);
        }
        kvp::build_set(pool, value_type, key, value).map_err(EngineError::Codec)?;
        if self.kvp_staged.iter().filter(|i| i.pool == pool).count() >= crate::MAX_ITEMS_PER_POOL {
            return Err(EngineError::QueueFull);
        }
        self.kvp_staged.push(StagedItem {
            pool,
            value_type,
            key: key.to_vec(),
            value: value.to_vec(),
        });
        Ok(())
    }

    /// Starts a harvest of the guest's four pools now, if none is running; the on-demand enumerate of the host's management
    /// API. Returns whether one was started.
    ///
    /// # Errors
    /// [`EngineError::NotNegotiated`] without KVP versions.
    pub fn request_harvest(&mut self, now_ms: u64) -> Result<bool, EngineError> {
        let now = self.clamp_now(now_ms);
        let v = self.negotiated[Service::Kvp.index()].ok_or(EngineError::NotNegotiated)?;
        if self.harvest.is_some() {
            return Ok(false);
        }
        self.harvest = Some(Harvest {
            pool: 0,
            items: Vec::new(),
        });
        self.send_enumerate(now, v, 0, 0);
        Ok(true)
    }

    /// Forgets a service's versions: its schedule stops and its replies are counted and dropped.
    pub fn clear_negotiated(&mut self, service: Service) {
        self.negotiated[service.index()] = None;
    }

    /// The negotiated versions of a service, if any.
    #[must_use]
    pub fn negotiated(&self, service: Service) -> Option<IcVersions> {
        self.negotiated[service.index()]
    }

    /// Supplies the guest's own reference counter (100 ns ticks) when the caller knows it; `None` forgets it.
    pub fn set_guest_reference_time(&mut self, ticks: Option<u64>) {
        self.guest_reference = ticks;
    }

    /// Changes whether samples may carry [`timesync::FLAG_SYNC`] from the next sample on.
    pub fn set_allow_clock_step(&mut self, allow: bool) {
        self.cfg.allow_clock_step = allow;
    }

    /// Takes every queued event, oldest first.
    pub fn drain_events(&mut self) -> Vec<Event> {
        self.events.drain(..).collect()
    }

    /// Events waiting in the queue.
    #[must_use]
    pub fn queued_events(&self) -> usize {
        self.events.len()
    }

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> &EngineStats {
        &self.stats
    }

    /// The configuration in force.
    #[must_use]
    pub const fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    /// The last heartbeat state change, or `None` before the first valid reply.
    #[must_use]
    pub const fn guest_state(&self) -> Option<GuestState> {
        match self.hb_status {
            HbStatus::Unknown => None,
            HbStatus::Responsive => Some(GuestState::Responsive),
            HbStatus::Unresponsive => Some(GuestState::Unresponsive),
        }
    }

    /// Heartbeats in a row without a reply.
    #[must_use]
    pub const fn heartbeat_missed(&self) -> u32 {
        self.hb_missed
    }

    /// Host-side KVP requests in flight, harvest requests included.
    #[must_use]
    pub fn pending_kvp(&self) -> usize {
        self.kvp_pending.len()
    }

    /// What the last completed harvests read from the guest, by pool.
    #[must_use]
    pub const fn harvest_store(&self) -> &KvpStore {
        &self.harvest_store
    }

    /// The items the guest acknowledged from [`Self::kvp_set`] (pools 0 and 3).
    #[must_use]
    pub const fn host_store(&self) -> &KvpStore {
        &self.host_store
    }

    /// The shutdown outcome, once there is one.
    #[must_use]
    pub const fn shutdown_outcome(&self) -> Option<ShutdownOutcome> {
        self.sd_outcome
    }

    /// The earliest `now_ms` at which [`Self::tick`] has something to do: a heartbeat, time sample or harvest coming due on
    /// a negotiated service, or a KVP or shutdown request that will have waited its timeout. `None` when nothing is
    /// scheduled (no service negotiated, or every interval 0 after its first run). A caller uses it to decide when to wake;
    /// it is never earlier than a deadline the engine would act on.
    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut consider = |at: u64| {
            if at != u64::MAX {
                best = Some(best.map_or(at, |b| b.min(at)));
            }
        };
        if self.negotiated[Service::Heartbeat.index()].is_some()
            && self.cfg.heartbeat_interval_ms != 0
        {
            match self.hb_out {
                // Under the policy the next request waits for this one to finish: its timeout is the deadline.
                Some(out) if self.policy().heartbeat_backoff => {
                    consider(out.sent.saturating_add(self.heartbeat_timeout_ms()));
                }
                _ => consider(self.hb_due),
            }
        }
        if self.negotiated[Service::TimeSync.index()].is_some() {
            consider(self.ts_due);
        }
        if self.negotiated[Service::Kvp.index()].is_some() {
            consider(self.kvp_due);
        }
        for (pending, sent) in self.kvp_pending.values() {
            consider(sent.saturating_add(self.kvp_timeout_of(pending)));
        }
        // A queue that is blocked on the in-flight cap cannot make progress before a pending request is answered or times
        // out, and those deadlines are already considered above: only a queue that can send asks for "now".
        if !self.kvp_push_queue.is_empty()
            && self.negotiated[Service::Kvp.index()].is_some()
            && self.host_kvp_pending() < self.cfg.max_pending_kvp
        {
            consider(self.last_now);
        }
        if let Some(lost) = self.hb_lost {
            consider(lost.saturating_add(self.heartbeat_timeout_ms()));
        }
        if let Some((_, sent)) = self.sd_out {
            consider(sent.saturating_add(self.cfg.shutdown_timeout_ms.max(1)));
        }
        best
    }

    fn push(&mut self, event: Event) {
        if self.events.len() >= self.cfg.max_events.max(1) {
            self.stats.events_dropped = self.stats.events_dropped.saturating_add(1);
        } else {
            self.events.push_back(event);
        }
    }

    fn bump(counter: &mut u64) {
        *counter = counter.saturating_add(1);
    }

    fn clamp_now(&mut self, now_ms: u64) -> u64 {
        if now_ms < self.last_now {
            Self::bump(&mut self.stats.time_regressions);
        } else {
            self.last_now = now_ms;
        }
        self.last_now
    }

    /// A transaction id not in use by `taken`.
    fn alloc_txn(&mut self, taken: impl Fn(u8) -> bool) -> u8 {
        for _ in 0..=255u16 {
            let t = self.next_txn;
            self.next_txn = self.next_txn.wrapping_add(1);
            if !taken(t) {
                return t;
            }
        }
        // Every id is in use: only reachable with 256 pending requests, which the caps forbid; reuse the next id.
        self.next_txn
    }

    fn request(
        versions: IcVersions,
        service: Service,
        txn: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, IcError> {
        let size = u16::try_from(payload.len()).map_err(|_| IcError::TooLong)?;
        let mut h = IcHeader::request(service.message_type(), size, txn);
        h.frame = versions.frame;
        h.message = versions.message;
        write_packet(&h, payload)
    }

    /// Advances the schedules to `now_ms` and expires what has waited too long. Sends at most one request per channel
    /// per call (no catch-up burst after a long gap).
    pub fn tick(&mut self, now_ms: u64, clock: &dyn ClockSource) {
        let now = self.clamp_now(now_ms);
        self.expire(now);
        if let Some(v) = self.negotiated[Service::Heartbeat.index()] {
            self.tick_heartbeat(now, v);
        }
        if let Some(v) = self.negotiated[Service::TimeSync.index()] {
            self.tick_timesync(now, v, clock);
        }
        if let Some(v) = self.negotiated[Service::Kvp.index()] {
            self.tick_kvp(now, v);
        }
    }

    /// `u64::MAX` means never.
    const fn is_due(now: u64, due: u64) -> bool {
        due != u64::MAX && now >= due
    }

    fn next_due(now: u64, interval: u64) -> u64 {
        if interval == 0 {
            u64::MAX
        } else {
            now.saturating_add(interval)
        }
    }

    fn tick_heartbeat(&mut self, now: u64, v: IcVersions) {
        if self.cfg.heartbeat_interval_ms == 0 || !Self::is_due(now, self.hb_due) {
            return;
        }
        if self.policy().heartbeat_backoff {
            // Sequential, as the host's loop: the next request waits for this one to be answered or to time out.
            if self.hb_out.is_some() {
                return;
            }
        } else if self.hb_out.take().is_some() {
            self.hb_missed = self.hb_missed.saturating_add(1);
            Self::bump(&mut self.stats.heartbeat_misses);
            if self.hb_missed >= self.cfg.heartbeat_miss_limit.max(1)
                && self.hb_status != HbStatus::Unresponsive
            {
                self.hb_status = HbStatus::Unresponsive;
                self.push(Event::GuestState(GuestState::Unresponsive));
            }
        }
        self.hb_due = Self::next_due(now, self.cfg.heartbeat_interval_ms);
        let seq = heartbeat::next_seq(self.cfg.profile, self.hb_last_seq);
        let txn = self.alloc_txn(|_| false);
        let payload = heartbeat::build_request_for(self.cfg.profile, seq);
        match Self::request(v, Service::Heartbeat, txn, &payload) {
            Ok(packet) => {
                self.hb_last_seq = Some(seq);
                self.hb_out = Some(HbOutstanding {
                    txn,
                    seq,
                    sent: now,
                });
                self.push(Event::Send {
                    service: Service::Heartbeat,
                    packet,
                });
            }
            Err(error) => self.push(Event::Fault {
                service: Service::Heartbeat,
                error,
            }),
        }
    }

    fn tick_timesync(&mut self, now: u64, v: IcVersions, clock: &dyn ClockSource) {
        if !Self::is_due(now, self.ts_due) {
            return;
        }
        if self.ts_out.take().is_some() {
            self.push(Event::TimeSync(TimeSyncEvent::Unanswered));
        }
        self.ts_due = Self::next_due(now, self.cfg.timesync_interval_ms);
        let flags = if self.cfg.allow_clock_step || self.ts_sync_pending {
            timesync::FLAG_SYNC
        } else {
            timesync::FLAG_SAMPLE
        };
        let sample = timesync::TimeSample::from_clock(clock, flags);
        let skip = if self
            .ts_last_reference
            .is_some_and(|last| sample.reference_time <= last)
        {
            Some(SkipReason::ClockBackwards)
        } else if self
            .guest_reference
            .is_some_and(|g| !sample.reference_time_is_below(g))
        {
            Some(SkipReason::ReferenceNotBelowGuest)
        } else {
            None
        };
        if let Some(reason) = skip {
            Self::bump(&mut self.stats.timesync_skipped);
            self.push(Event::TimeSync(TimeSyncEvent::Skipped(reason)));
            return;
        }
        let txn = self.alloc_txn(|_| false);
        let built = if self.policy().timesync_below4_samples {
            sample.to_packet_host(self.cfg.profile, &v, txn)
        } else {
            sample.to_packet_for(self.cfg.profile, &v, txn)
        };
        match built {
            Ok(packet) => {
                self.ts_sync_pending = false;
                self.ts_last_reference = Some(sample.reference_time);
                self.ts_out = Some(txn);
                self.push(Event::Send {
                    service: Service::TimeSync,
                    packet,
                });
            }
            Err(error) => self.push(Event::Fault {
                service: Service::TimeSync,
                error,
            }),
        }
    }

    /// Sends as many staged items as the in-flight cap allows ([`HostPolicy::kvp_push`]).
    fn drain_kvp_push(&mut self, now: u64) {
        while let Some(item) = self.kvp_push_queue.pop_front() {
            let payload = match kvp::build_set(item.pool, item.value_type, &item.key, &item.value) {
                Ok(p) => p,
                Err(error) => {
                    self.push(Event::Fault {
                        service: Service::Kvp,
                        error,
                    });
                    continue;
                }
            };
            let pending = KvpPending::Set {
                pool: item.pool,
                value_type: item.value_type,
                key: item.key.clone(),
                value: item.value.clone(),
            };
            // Any other refusal drops the item; only a full table keeps it for the next tick.
            if self.send_host_kvp(now, item.pool, &payload, pending) == Err(EngineError::QueueFull)
            {
                self.kvp_push_queue.push_front(item);
                break;
            }
        }
    }

    fn tick_kvp(&mut self, now: u64, v: IcVersions) {
        if self.policy().kvp_push {
            self.drain_kvp_push(now);
            return;
        }
        if !Self::is_due(now, self.kvp_due) {
            return;
        }
        self.kvp_due = Self::next_due(now, self.cfg.kvp_harvest_interval_ms);
        // A harvest still running when the next one is due is left to finish; the cadence moves on.
        if self.harvest.is_none() {
            self.harvest = Some(Harvest {
                pool: 0,
                items: Vec::new(),
            });
            self.send_enumerate(now, v, 0, 0);
        }
    }

    /// Sends the enumerate request for `pool` at `index` and records it; ends the harvest on a codec fault.
    fn send_enumerate(&mut self, now: u64, v: IcVersions, pool: u8, index: u32) {
        let txn = {
            let taken: Vec<u8> = self.kvp_pending.keys().copied().collect();
            self.alloc_txn(|t| taken.contains(&t))
        };
        let built =
            kvp::build_enumerate(pool, index).and_then(|p| Self::request(v, Service::Kvp, txn, &p));
        match built {
            Ok(packet) => {
                self.kvp_pending
                    .insert(txn, (KvpPending::Enumerate { pool, index }, now));
                self.push(Event::Send {
                    service: Service::Kvp,
                    packet,
                });
            }
            Err(error) => {
                self.harvest = None;
                self.push(Event::Kvp(KvpEvent::HarvestAborted {
                    pool,
                    reason: AbortReason::Codec(error),
                }));
            }
        }
    }

    fn expire(&mut self, now: u64) {
        if let Some(lost) = self.hb_lost {
            if self.negotiated[Service::Heartbeat.index()].is_some() {
                self.hb_lost = None;
            } else {
                let timeout = self.heartbeat_timeout_ms();
                if now.saturating_sub(lost) >= timeout {
                    self.heartbeat_failed(timeout);
                    self.hb_lost = (self.hb_status != HbStatus::Unresponsive).then_some(now);
                }
            }
        }
        if self.policy().heartbeat_backoff {
            if let Some(out) = self.hb_out {
                let timeout = self.heartbeat_timeout_ms();
                if now.saturating_sub(out.sent) >= timeout {
                    self.heartbeat_failed(timeout);
                }
            }
        }
        let late: Vec<u8> = self
            .kvp_pending
            .iter()
            .filter(|(_, (p, sent))| now.saturating_sub(*sent) >= self.kvp_timeout_of(p))
            .map(|(t, _)| *t)
            .collect();
        for t in late {
            let Some((p, _)) = self.kvp_pending.remove(&t) else {
                continue;
            };
            match p {
                KvpPending::Enumerate { pool, .. } => {
                    self.harvest = None;
                    self.push(Event::Kvp(KvpEvent::HarvestAborted {
                        pool,
                        reason: AbortReason::Timeout,
                    }));
                }
                KvpPending::Set { pool, .. } | KvpPending::Delete { pool, .. } => {
                    self.push(Event::Kvp(KvpEvent::RequestTimedOut { pool }));
                }
            }
        }
        if let Some((_, sent)) = self.sd_out {
            if now.saturating_sub(sent) >= self.cfg.shutdown_timeout_ms.max(1) {
                self.sd_out = None;
                self.finish_shutdown(ShutdownOutcome::Timeout);
            }
        }
    }

    /// One failed heartbeat under [`HostPolicy::heartbeat_backoff`] (a timeout or a wrong sequence; the host does not
    /// disconnect for either): counts a miss, raises the back-off level up to `miss_limit - 1`, and declares the guest
    /// unresponsive at the limit. `timeout` is `Some` for a timeout, which is reported as an event.
    fn heartbeat_failed_with(&mut self, timeout: Option<u64>) {
        self.hb_out = None;
        self.hb_missed = self.hb_missed.saturating_add(1);
        Self::bump(&mut self.stats.heartbeat_misses);
        let limit = self.cfg.heartbeat_miss_limit.max(1);
        self.hb_backoff = (self.hb_backoff + 1).min(limit - 1);
        if let Some(timeout_ms) = timeout {
            self.push(Event::HeartbeatTimeout {
                timeout_ms,
                misses: self.hb_missed,
            });
        }
        if self.hb_missed >= limit && self.hb_status != HbStatus::Unresponsive {
            self.hb_status = HbStatus::Unresponsive;
            self.push(Event::GuestState(GuestState::Unresponsive));
        }
    }

    fn heartbeat_failed(&mut self, timeout: u64) {
        self.heartbeat_failed_with(Some(timeout));
    }

    /// Host-initiated KVP requests in flight (set and delete; a harvest enumeration is not counted against the cap).
    fn host_kvp_pending(&self) -> usize {
        self.kvp_pending
            .values()
            .filter(|(p, _)| !matches!(p, KvpPending::Enumerate { .. }))
            .count()
    }

    /// The host disconnects `service` and negotiates again: forget its versions and outstanding request, tell the caller.
    fn disconnect(&mut self, service: Service, reason: DisconnectReason) {
        Self::bump(&mut self.stats.disconnects);
        self.negotiated[service.index()] = None;
        if service == Service::Heartbeat {
            self.hb_out = None;
            // The service is gone but the guest owes an answer to the renegotiation: keep counting timeouts, bounded by
            // the miss limit (the first one at `last_now + timeout`).
            if self.policy().heartbeat_backoff
                && self.cfg.heartbeat_interval_ms != 0
                && self.hb_status != HbStatus::Unresponsive
            {
                self.hb_lost = Some(self.last_now);
            }
        }
        self.push(Event::Disconnect { service, reason });
    }

    fn finish_shutdown(&mut self, outcome: ShutdownOutcome) {
        self.sd_outcome = Some(outcome);
        self.push(Event::Outcome(outcome));
    }

    /// Sends the one shutdown request.
    ///
    /// # Errors
    /// [`EngineError::NotNegotiated`], [`EngineError::AlreadyRequested`] (a second request is refused whatever became of
    /// the first) or [`EngineError::Codec`].
    pub fn request_shutdown(
        &mut self,
        now_ms: u64,
        request: &shutdown::ShutdownRequest,
    ) -> Result<(), EngineError> {
        let now = self.clamp_now(now_ms);
        let v = self.negotiated[Service::Shutdown.index()].ok_or(EngineError::NotNegotiated)?;
        if self.sd_out.is_some() || self.sd_outcome.is_some() {
            return Err(EngineError::AlreadyRequested);
        }
        let txn = self.alloc_txn(|_| false);
        let packet = if self.policy().shutdown_host_shape {
            let mut host = request.clone();
            host.reason_code = shutdown::HOST_REASON_CODE;
            host.timeout_seconds = shutdown::HOST_TIMEOUT_SECONDS;
            host.to_packet_gated(self.cfg.profile, Some(&v), txn)
        } else {
            request.to_packet_for(self.cfg.profile, Some(&v), txn)
        }
        .map_err(EngineError::Codec)?;
        self.sd_out = Some((txn, now));
        self.push(Event::Send {
            service: Service::Shutdown,
            packet,
        });
        Ok(())
    }

    /// Sets an item in pool 0 or 3 of the guest; the host-side copy changes when the guest answers with status 0.
    ///
    /// # Errors
    /// [`EngineError::NotNegotiated`], [`EngineError::PoolNotSettable`], [`EngineError::QueueFull`] or
    /// [`EngineError::Codec`].
    pub fn kvp_set(
        &mut self,
        now_ms: u64,
        pool: u8,
        value_type: u32,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), EngineError> {
        self.host_kvp_gate(pool)?;
        let payload = kvp::build_set(pool, value_type, key, value).map_err(EngineError::Codec)?;
        let pending = KvpPending::Set {
            pool,
            value_type,
            key: key.to_vec(),
            value: value.to_vec(),
        };
        self.send_host_kvp(now_ms, pool, &payload, pending)
    }

    /// Deletes an item in pool 0 or 3 of the guest.
    ///
    /// # Errors
    /// As [`Self::kvp_set`].
    pub fn kvp_delete(&mut self, now_ms: u64, pool: u8, key: &[u8]) -> Result<(), EngineError> {
        self.host_kvp_gate(pool)?;
        let payload = kvp::build_delete(pool, key).map_err(EngineError::Codec)?;
        let pending = KvpPending::Delete {
            pool,
            key: key.to_vec(),
        };
        self.send_host_kvp(now_ms, pool, &payload, pending)
    }

    fn host_kvp_gate(&self, pool: u8) -> Result<(), EngineError> {
        if self.negotiated[Service::Kvp.index()].is_none() {
            return Err(EngineError::NotNegotiated);
        }
        if !kvp::is_settable_pool(pool) {
            return Err(EngineError::PoolNotSettable);
        }
        Ok(())
    }

    fn send_host_kvp(
        &mut self,
        now_ms: u64,
        pool: u8,
        payload: &[u8],
        pending: KvpPending,
    ) -> Result<(), EngineError> {
        let now = self.clamp_now(now_ms);
        let v = self.negotiated[Service::Kvp.index()].ok_or(EngineError::NotNegotiated)?;
        if !kvp::is_settable_pool(pool) {
            return Err(EngineError::PoolNotSettable);
        }
        let host_pending = self.host_kvp_pending();
        if host_pending >= self.cfg.max_pending_kvp {
            return Err(EngineError::QueueFull);
        }
        let txn = {
            let taken: Vec<u8> = self.kvp_pending.keys().copied().collect();
            self.alloc_txn(|t| taken.contains(&t))
        };
        let packet = Self::request(v, Service::Kvp, txn, payload).map_err(EngineError::Codec)?;
        self.kvp_pending.insert(txn, (pending, now));
        self.push(Event::Send {
            service: Service::Kvp,
            packet,
        });
        Ok(())
    }

    /// Feeds one packet the guest sent on `service`'s channel. Anything that is not a valid reply to a pending request is
    /// counted in [`EngineStats`] and otherwise ignored.
    ///
    /// Under [`HostPolicy::strict_receive`] the buffer may hold several IC messages back to back
    /// ([`split_packets`]) and each is checked by [`parse_packet_strict`].
    pub fn on_packet(&mut self, now_ms: u64, service: Service, packet: &[u8]) {
        let now = self.clamp_now(now_ms);
        if self.policy().strict_receive {
            for one in split_packets(packet) {
                self.on_one_packet(now, service, one, true);
            }
        } else {
            self.on_one_packet(now, service, packet, false);
        }
    }

    fn on_one_packet(&mut self, now: u64, service: Service, packet: &[u8], strict: bool) {
        let Some(v) = self.negotiated[service.index()] else {
            Self::bump(&mut self.stats.not_negotiated);
            return;
        };
        let parsed = if strict {
            parse_packet_strict(packet, Some(&v))
        } else {
            parse_packet(packet, Some(&v))
        };
        let Ok((h, payload)) = parsed else {
            Self::bump(&mut self.stats.bad_packets);
            if service == Service::Heartbeat
                && self.policy().heartbeat_backoff
                && self.hb_out.is_some()
            {
                self.disconnect(Service::Heartbeat, DisconnectReason::BadReply);
            }
            return;
        };
        if h.msg_type != service.message_type() {
            Self::bump(&mut self.stats.bad_packets);
            return;
        }
        if !h.is_reply() {
            Self::bump(&mut self.stats.unexpected_requests);
            return;
        }
        match service {
            Service::Heartbeat => self.on_heartbeat(&h, payload),
            Service::TimeSync => self.on_timesync(&h, payload),
            Service::Kvp => self.on_kvp(now, v, &h, payload),
            Service::Shutdown => self.on_shutdown(&h),
        }
    }

    fn on_heartbeat(&mut self, h: &IcHeader, payload: &[u8]) {
        let Some(out) = self.hb_out.filter(|o| o.txn == h.transaction_id) else {
            Self::bump(&mut self.stats.unexpected_replies);
            return;
        };
        if self.policy().heartbeat_backoff {
            self.on_heartbeat_host(h, payload, out.seq);
            return;
        }
        if h.status != 0 || !heartbeat::is_valid_reply_for(self.cfg.profile, out.seq, payload) {
            Self::bump(&mut self.stats.bad_replies);
            return;
        }
        self.hb_out = None;
        self.hb_missed = 0;
        let next = match self.hb_status {
            HbStatus::Unknown => Some(GuestState::Responsive),
            HbStatus::Unresponsive => Some(GuestState::Recovered),
            HbStatus::Responsive => None,
        };
        self.hb_status = HbStatus::Responsive;
        if let Some(s) = next {
            self.push(Event::GuestState(s));
        }
    }

    /// A reply to the outstanding heartbeat under [`HostPolicy::heartbeat_backoff`]: a bad status, a reply longer than 16
    /// bytes or one too short to read disconnects; a wrong sequence is a failure without a disconnect; a right one shrinks
    /// the back-off by one level.
    fn on_heartbeat_host(&mut self, h: &IcHeader, payload: &[u8], request_seq: u64) {
        let reason = if h.status != 0 {
            Some(DisconnectReason::BadStatus(h.status))
        } else if payload.len() > heartbeat::HOST_MAX_REPLY_SIZE {
            Some(DisconnectReason::OversizedReply)
        } else if heartbeat::seq_for(self.cfg.profile, payload).is_err() {
            Some(DisconnectReason::BadReply)
        } else {
            None
        };
        if let Some(reason) = reason {
            Self::bump(&mut self.stats.bad_replies);
            self.disconnect(Service::Heartbeat, reason);
            return;
        }
        if !heartbeat::is_valid_reply_for(self.cfg.profile, request_seq, payload) {
            Self::bump(&mut self.stats.bad_replies);
            self.heartbeat_failed_with(None);
            return;
        }
        self.hb_out = None;
        self.hb_missed = 0;
        self.hb_backoff = self.hb_backoff.saturating_sub(1);
        let next = match self.hb_status {
            HbStatus::Unknown => Some(GuestState::Responsive),
            HbStatus::Unresponsive => Some(GuestState::Recovered),
            HbStatus::Responsive => None,
        };
        self.hb_status = HbStatus::Responsive;
        if let Some(s) = next {
            self.push(Event::GuestState(s));
        }
    }

    fn on_timesync(&mut self, h: &IcHeader, payload: &[u8]) {
        if self.ts_out != Some(h.transaction_id) {
            Self::bump(&mut self.stats.unexpected_replies);
            return;
        }
        let below4 = self.policy().timesync_below4_samples
            && self.negotiated[Service::TimeSync.index()].is_some_and(|v| v.message.major < 4);
        let readable = if below4 {
            timesync::TimeSample::from_payload_below4(payload).is_ok()
        } else {
            timesync::TimeSample::from_payload_for(self.cfg.profile, payload).is_ok()
        };
        if h.status != 0 || !readable {
            Self::bump(&mut self.stats.bad_replies);
            return;
        }
        self.ts_out = None;
        self.push(Event::TimeSync(TimeSyncEvent::Acknowledged));
    }

    fn on_shutdown(&mut self, h: &IcHeader) {
        let Some((txn, _)) = self.sd_out else {
            Self::bump(&mut self.stats.unexpected_replies);
            return;
        };
        if txn != h.transaction_id {
            Self::bump(&mut self.stats.unexpected_replies);
            return;
        }
        self.sd_out = None;
        let status = if self.policy().shutdown_host_shape {
            shutdown::host_reply_status(h.status)
        } else {
            h.status
        };
        let outcome = if status == shutdown::STATUS_OK {
            ShutdownOutcome::Accepted
        } else {
            ShutdownOutcome::Refused(status)
        };
        self.finish_shutdown(outcome);
    }

    fn on_kvp(&mut self, now: u64, v: IcVersions, h: &IcHeader, payload: &[u8]) {
        let Some((pending, _)) = self.kvp_pending.remove(&h.transaction_id) else {
            Self::bump(&mut self.stats.unexpected_replies);
            return;
        };
        match pending {
            KvpPending::Enumerate { pool, index } => {
                self.on_enumerate_reply(now, v, h, payload, pool, index);
            }
            KvpPending::Set {
                pool,
                value_type,
                key,
                value,
            } => {
                if h.status == kvp::STATUS_OK
                    && self.host_store.set(pool, value_type, &key, &value).is_err()
                {
                    Self::bump(&mut self.stats.store_refused);
                }
                self.push(Event::Kvp(KvpEvent::SetAnswered {
                    pool,
                    status: h.status,
                }));
            }
            KvpPending::Delete { pool, key } => {
                if h.status == kvp::STATUS_OK {
                    self.host_store.delete(pool, &key);
                }
                self.push(Event::Kvp(KvpEvent::DeleteAnswered {
                    pool,
                    status: h.status,
                }));
            }
        }
    }

    fn abort_harvest(&mut self, pool: u8, reason: AbortReason) {
        self.harvest = None;
        self.push(Event::Kvp(KvpEvent::HarvestAborted { pool, reason }));
    }

    fn on_enumerate_reply(
        &mut self,
        now: u64,
        v: IcVersions,
        h: &IcHeader,
        payload: &[u8],
        pool: u8,
        index: u32,
    ) {
        if self.harvest.as_ref().is_none_or(|hv| hv.pool != pool) {
            Self::bump(&mut self.stats.unexpected_replies);
            return;
        }
        if h.status == kvp::STATUS_NO_MORE_ITEMS {
            self.finish_pool(now, v, pool, false);
            return;
        }
        if h.status != kvp::STATUS_OK {
            self.abort_harvest(pool, AbortReason::Status(h.status));
            return;
        }
        let Ok(item) = kvp::parse_enumerate_reply(payload) else {
            Self::bump(&mut self.stats.bad_replies);
            self.abort_harvest(pool, AbortReason::Malformed);
            return;
        };
        if item.index != index {
            // The guest answered a different index than the one asked: out of order or invented.
            Self::bump(&mut self.stats.bad_replies);
            self.abort_harvest(pool, AbortReason::Malformed);
            return;
        }
        let Some(hv) = self.harvest.as_mut() else {
            return;
        };
        hv.items.push(item);
        if hv.items.len() >= crate::MAX_ITEMS_PER_POOL {
            // The pool may hold more; the cap is the host's choice (`crate::MAX_ITEMS_PER_POOL`).
            Self::bump(&mut self.stats.harvest_truncated);
            self.finish_pool(now, v, pool, true);
        } else {
            self.send_enumerate(now, v, pool, index.saturating_add(1));
        }
    }

    fn finish_pool(&mut self, now: u64, v: IcVersions, pool: u8, truncated: bool) {
        let Some(hv) = self.harvest.take() else {
            return;
        };
        // Replace what the store held for the pool: delete the first item until none is left, then insert the new ones.
        while let Some(key) = self
            .harvest_store
            .enumerate(pool, 0)
            .map(|(k, _, _)| k.to_vec())
        {
            self.harvest_store.delete(pool, &key);
        }
        for item in &hv.items {
            if self
                .harvest_store
                .set(pool, item.value_type, &item.key, &item.value)
                .is_err()
            {
                Self::bump(&mut self.stats.store_refused);
            }
        }
        self.push(Event::Harvested {
            pool,
            items: hv.items,
            truncated,
        });
        if pool + 1 < kvp::POOL_COUNT {
            self.harvest = Some(Harvest {
                pool: pool + 1,
                items: Vec::new(),
            });
            self.send_enumerate(now, v, pool + 1, 0);
        }
    }
}

#[cfg(test)]
mod tests;
