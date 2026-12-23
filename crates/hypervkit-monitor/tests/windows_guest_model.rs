//! A scripted Windows guest model driven against the public pieces the monitor is made of.
//!
//! **What this is.** `Monitor` and its `Hypervisor` seam are private to `hypervkit-monitor`, so the monitor itself cannot be
//! driven from an integration test. This file therefore composes, from public items only, what the monitor composes: the
//! real [`Host`] (version ceiling, offers, GPADLs, OPEN, probe polling), real [`IcChannel`]s under the real
//! [`EngineHost`], the real Windows-shaped storage responder over a [`ReadOnlyDisk`], and the real Windows-shaped netvsc
//! responder, all selected from one [`VmConfig`] by `GuestDialect`. The glue (`Rig::new`, `Rig::service`, `Rig::open`) is
//! this file's own transcription of `Monitor::configure_services`, `offer_windows_devices`, `service_channels` and
//! `discover_channels`; where it differs from them it is said below. `RunReport` can only be built by `Vm::run`, which needs
//! a partition, so the counters asserted here are the ones that feed it: [`EngineHost::report`], the shared
//! `StorvscStats` and `NetVspStats`, the disk's `DiskStats` and the host's `ProbeStats`.
//!
//! **The guest.** `GuestLib` is the receive side of the Windows guest's VMBus library as `docs/ghidra-vmbkmcl-findings.md`
//! section 2 reads it from a decompile (not a Windows guest, none has run): only a type `0xb` packet whose transaction id
//! (low 32 bits) is pending completes a request, types 6, 7 and 9 are never matched and go to the client's callback, a
//! completion for an id that is not pending (id 0 included) and a type outside {6, 7, 9, 0xb} are faults, and a payload
//! above the channel maximum (0x40 for storvsc, 0x8008 for netvsc, the IC packet size for the integration channels)
//! is a fault. The guest sends the packets `docs/ghidra-storvsc-findings.md`, `docs/ghidra-scsi-boot-findings.md` and
//! `docs/ghidra-netvsc-findings.md` say it sends, with the library's own flags rule: in-band flags are 1 always, and the
//! transaction id is 0 when no completion is wanted.
//!
//! A pass says the host's bytes meet that reading, not that a Windows guest links up.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::unchecked_time_subtraction
)]

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hypervkit_ic::engine::{EngineConfig, GuestState, ShutdownOutcome};
use hypervkit_ic::proto::{self as ic, IcHeader, IcProfile, IcVersion};
use hypervkit_ic::proto::{HEARTBEAT_CLASS, KVP_CLASS, SHUTDOWN_CLASS, TIMESYNC_CLASS};
use hypervkit_ic::{EngineHost, IcChannel, IcKind, IcResults, pipe_packet};
use hypervkit_mem::GuestMemory;
use hypervkit_monitor::storvsc::disk;
use hypervkit_monitor::storvsc::{StorvscResponder, StorvscStats};
use hypervkit_monitor::vm::{
    GuestDialect, HEARTBEAT_INSTANCE, KVP_INSTANCE, OfferProfile, SHUTDOWN_INSTANCE,
    TIMESYNC_INSTANCE, VmConfig, WINDOWS_DISK_INSTANCE, WINDOWS_NETVSC_INSTANCE, WindowsDisk,
};
use hypervkit_netvsc_protocol::NETWORK_CLASS;
use hypervkit_netvsp::{NetVspLink, NetVspStats};
use hypervkit_storvsc_protocol::{MAX_PACKET_LEN, SCSI_CLASS, STATUS_REVISION_MISMATCH, op};
use hypervkit_virtio::blk::{BlkError, BlockBackend, ReadOnlyMemBackend};
use hypervkit_vmbus::Host;
use hypervkit_vmbus::probe::{ChannelId, ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::message::{GuestMessage, HostMessage, InitiateContact, Offer, Open};
use hypervkit_vmbus_protocol::packet::Packet;
use hypervkit_vmbus_protocol::{Ring, SparseMemory, message};

// ---- wire helpers ----------------------------------------------------------------------------------------------------

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// An NVSP message of `len` bytes with the given `(offset, word)` pairs.
fn nvsp(len: usize, words: &[(usize, u32)]) -> Vec<u8> {
    let mut p = vec![0u8; len];
    for &(at, v) in words {
        p[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    p
}

/// The body of a GPA-direct packet after its 16-byte descriptor: 4 junk bytes at +0x10 (the guest leaves them unwritten),
/// the range count at +0x14, then `{byte count, byte offset, frame numbers}` per range, then `inline`. Returns the data
/// offset in 8-byte units (as the descriptor carries it) and the body.
fn gpa_direct(ranges: &[(u32, u32, &[u64])], inline: &[u8]) -> (u16, Vec<u8>) {
    let mut body = vec![0u8; 8];
    body[0..4].copy_from_slice(&0x5a5a_5a5au32.to_le_bytes());
    body[4..8].copy_from_slice(&(ranges.len() as u32).to_le_bytes());
    for (len, off, pfns) in ranges {
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&off.to_le_bytes());
        for pfn in *pfns {
            body.extend_from_slice(&pfn.to_le_bytes());
        }
    }
    let data_offset = 16 + body.len();
    body.extend_from_slice(inline);
    (u16::try_from(data_offset / 8).unwrap(), body)
}

/// A `vstor_packet` of `len` bytes (48 or 64) carrying `operation` and `version` at offset 12.
fn vstor(len: usize, operation: u32, version: u16) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0..4].copy_from_slice(&operation.to_le_bytes());
    p[4..8].copy_from_slice(&1u32.to_le_bytes());
    p[12..14].copy_from_slice(&version.to_le_bytes());
    p
}

/// An `EXECUTE_SRB` `vstor_packet` for path/target/lun `addr`.
fn vstor_srb(addr: [u8; 3], cdb: &[u8], dtl: u32, data_in: u8) -> Vec<u8> {
    let mut p = vec![0u8; 64];
    p[0..4].copy_from_slice(&op::EXECUTE_SRB.to_le_bytes());
    p[4..8].copy_from_slice(&1u32.to_le_bytes());
    p[12..14].copy_from_slice(&0x34u16.to_le_bytes());
    p[17..20].copy_from_slice(&addr);
    p[20] = u8::try_from(cdb.len()).unwrap();
    p[21] = 0x14;
    p[22] = data_in;
    p[24..28].copy_from_slice(&dtl.to_le_bytes());
    p[28..28 + cdb.len()].copy_from_slice(cdb);
    p
}

fn inquiry_cdb(page: Option<u8>, alloc: u16) -> Vec<u8> {
    let [hi, lo] = alloc.to_be_bytes();
    vec![0x12, u8::from(page.is_some()), page.unwrap_or(0), hi, lo, 0]
}

fn read10_cdb(lba: u32, blocks: u16) -> Vec<u8> {
    let mut c = vec![0x28, 0];
    c.extend_from_slice(&lba.to_be_bytes());
    c.push(0);
    c.extend_from_slice(&blocks.to_be_bytes());
    c.push(0);
    c
}

fn rndis(kind: u32, req_id: u32, rest: &[u32]) -> Vec<u8> {
    let mut m = vec![0u8; 12 + 4 * rest.len()];
    m[0..4].copy_from_slice(&kind.to_le_bytes());
    let l = m.len() as u32;
    m[4..8].copy_from_slice(&l.to_le_bytes());
    m[8..12].copy_from_slice(&req_id.to_le_bytes());
    for (i, v) in rest.iter().enumerate() {
        m[12 + 4 * i..16 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    m
}

/// A QUERY as the Windows guest builds it: a zero-filled information buffer of `buffer` bytes.
fn rndis_query(req_id: u32, oid: u32, buffer: usize) -> Vec<u8> {
    let mut m = rndis(4, req_id, &[oid, buffer as u32, 0x14, 0]);
    m.resize(m.len() + buffer, 0);
    let l = m.len() as u32;
    m[4..8].copy_from_slice(&l.to_le_bytes());
    m
}

const OID_FRAME_SIZE: u32 = 0x0001_0106;
const OID_LINK_SPEED: u32 = 0x0001_0107;
const OID_MEDIA: u32 = 0x0001_0114;
const OID_FILTER: u32 = 0x0001_010e;
const OID_SUPPORTED: u32 = 0x0001_0101;
const OID_PERM_MAC: u32 = 0x0101_0101;
const OID_CUR_MAC: u32 = 0x0101_0102;

/// The six-byte address the netvsc model serves (`hypervkit_netvsp::MAC`), spelled out so a change shows here.
const MAC: [u8; 6] = [0x02, 0x48, 0x57, 0x00, 0x00, 0x01];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }
}

/// FNV-1a over `bytes`, to pin a golden transcript without keeping its bytes in the file.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

// ---- the guest library model -----------------------------------------------------------------------------------------

/// One packet the library queued to the client's callback (types 6, 7 and 9 are never matched to a transaction).
#[derive(Clone, Debug)]
struct Cb {
    ty: u16,
    txid: u64,
    flags: u16,
    /// Everything after the 16-byte descriptor, padding included.
    body: Vec<u8>,
}

/// The receive side of the Windows guest's VMBus library (`FUN_140005dd0`, from a decompile).
#[derive(Debug, Default)]
struct GuestLib {
    max: usize,
    next_id: u32,
    pending: BTreeMap<u32, String>,
    completed: Vec<(u32, Vec<u8>)>,
    callbacks: Vec<Cb>,
    faults: Vec<String>,
    /// Requests that asked for a completion.
    requests: u64,
    /// Completions the library matched to a pending request, over its life.
    done: u64,
}

impl GuestLib {
    fn new(max: usize) -> Self {
        Self {
            max,
            ..Self::default()
        }
    }

    /// A small non-zero transaction id for a request that wants a completion, as `0x140010cc4` allocates.
    fn alloc(&mut self, what: &str) -> u64 {
        self.next_id += 1;
        self.requests += 1;
        self.pending.insert(self.next_id, what.to_owned());
        u64::from(self.next_id)
    }

    fn receive(&mut self, raw: &[u8]) {
        if raw.len() < 0x10 {
            self.faults.push(format!("packet of {} bytes", raw.len()));
            return;
        }
        let ty = le16(raw, 0);
        let off = usize::from(le16(raw, 2)) * 8;
        let len = usize::from(le16(raw, 4)) * 8;
        let flags = le16(raw, 6);
        let txid = le64(raw, 8);
        if len < 0x10 || len != raw.len() {
            self.faults.push(format!(
                "descriptor length {len} against {} bytes",
                raw.len()
            ));
            return;
        }
        if off < 0x10 || off > len {
            self.faults
                .push(format!("fault 0: data offset {off} of {len}"));
            return;
        }
        let payload = len - off;
        match ty {
            6 | 7 | 9 => {
                if payload > self.max {
                    self.faults.push(format!(
                        "fault 0: type {ty} payload {payload:#x} above the maximum {:#x}",
                        self.max
                    ));
                    return;
                }
                self.callbacks.push(Cb {
                    ty,
                    txid,
                    flags,
                    body: raw[16..len].to_vec(),
                });
            }
            0xb => {
                if payload > self.max {
                    self.faults.push(format!(
                        "fault 2: completion payload {payload:#x} above the maximum {:#x}",
                        self.max
                    ));
                    return;
                }
                let id = txid as u32;
                if self.pending.remove(&id).is_some() {
                    self.done += 1;
                    self.completed.push((id, raw[off..len].to_vec()));
                } else {
                    self.faults
                        .push(format!("fault 2: completion of id {txid:#x} not pending"));
                }
            }
            other => self.faults.push(format!("fault 3: packet type {other}")),
        }
    }
}

// ---- responder wrappers ----------------------------------------------------------------------------------------------

/// A responder the test can still read after the host owns the box.
struct Shared<R>(Arc<Mutex<R>>);

impl<R: ProbeResponder> ProbeResponder for Shared<R> {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        self.0.lock().unwrap().on_packet(packet)
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        self.0.lock().unwrap().on_packet_with_memory(packet, memory)
    }

    fn on_poll(&mut self, memory: &mut ProbeMemory<'_>) -> Vec<Reply> {
        self.0.lock().unwrap().on_poll(memory)
    }
}

/// The mutant "the completion type conversion is dropped": every completion goes out as an in-band packet.
struct DropCompletionType(Box<dyn ProbeResponder + Send>);

impl DropCompletionType {
    fn convert(mut replies: Vec<Reply>) -> Vec<Reply> {
        for r in &mut replies {
            if r.packet_type == 0xb {
                r.packet_type = 6;
            }
        }
        replies
    }
}

impl ProbeResponder for DropCompletionType {
    fn on_packet(&mut self, packet: &Packet) -> Vec<Reply> {
        Self::convert(self.0.on_packet(packet))
    }

    fn on_packet_with_memory(
        &mut self,
        packet: &Packet,
        memory: &mut ProbeMemory<'_>,
    ) -> Vec<Reply> {
        Self::convert(self.0.on_packet_with_memory(packet, memory))
    }
}

/// A backend over `image` that counts what the disk asks of it and refuses every write.
#[derive(Debug, Default)]
struct Counts {
    reads: u64,
    writes: u64,
    flushes: u64,
}

struct Spy {
    inner: ReadOnlyMemBackend,
    counts: Arc<Mutex<Counts>>,
}

impl BlockBackend for Spy {
    fn len_sectors(&self) -> u64 {
        self.inner.len_sectors()
    }

    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        self.counts.lock().unwrap().reads += 1;
        self.inner.read(sector, buf)
    }

    fn write(&mut self, _sector: u64, _data: &[u8]) -> Result<(), BlkError> {
        self.counts.lock().unwrap().writes += 1;
        Err(BlkError::Io)
    }

    fn flush(&mut self) -> Result<(), BlkError> {
        self.counts.lock().unwrap().flushes += 1;
        Ok(())
    }

    fn read_only(&self) -> bool {
        true
    }
}

const SECTORS: u64 = 64;

/// Sector `s` of the test disk: a pattern that tells every sector and every byte apart.
fn sector(s: u64) -> Vec<u8> {
    (0..512u64)
        .map(|i| u8::try_from((s * 31 + i * 7 + 1) & 0xff).unwrap())
        .collect()
}

fn image() -> Vec<u8> {
    (0..SECTORS).flat_map(sector).collect()
}

fn windows_config(counts: &Arc<Mutex<Counts>>) -> VmConfig {
    let counts = Arc::clone(counts);
    VmConfig {
        dialect: GuestDialect::Windows,
        windows_disk: Some(WindowsDisk::from_backend(move || {
            Box::new(Spy {
                inner: ReadOnlyMemBackend::from_bytes(image()),
                counts: Arc::clone(&counts),
            })
        })),
        windows_netvsc: true,
        ic_engine_config: EngineConfig {
            heartbeat_interval_ms: 1_000,
            heartbeat_miss_limit: 3,
            ..EngineConfig::default()
        },
        ..VmConfig::default()
    }
}

// ---- the rig ---------------------------------------------------------------------------------------------------------

const HB: u32 = 1;
const TS: u32 = 2;
const SD: u32 = 3;
const KVP: u32 = 4;
const DISK: u32 = 5;
const NET: u32 = 6;

/// The `VMBus` version table of the decompiled Windows guest (`docs/ghidra-vmbus-guest-findings.md` section 2), newest
/// first.
const WINDOWS_VERSIONS: [u32; 9] = [
    6 << 16,
    5 << 16 | 3,
    5 << 16 | 2,
    4 << 16 | 1,
    4 << 16,
    3 << 16,
    2 << 16 | 4,
    1 << 16 | 1,
    13,
];

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

/// The instance GUIDs of the Windows guest's own table (`docs/ghidra-icsvc-findings.md` section 2). The crate keeps its copy
/// private, so these are this file's transcription: a drift in the crate's copy is not caught here.
const WINDOWS_INSTANCES: [[u8; 16]; 4] = [
    guid(
        0xfd14_9e91,
        0x82e0,
        0x4a7d,
        [0xaf, 0xa6, 0x2a, 0x41, 0x66, 0xcb, 0xd7, 0xc0],
    ),
    guid(
        0x2dd1_ce17,
        0x079e,
        0x403c,
        [0xb3, 0x52, 0xa1, 0x92, 0x1e, 0xe2, 0x07, 0xee],
    ),
    guid(
        0xb665_0ff7,
        0x33bc,
        0x4840,
        [0x80, 0x48, 0xe0, 0x67, 0x67, 0x86, 0xf3, 0x93],
    ),
    guid(
        0x242f_f919,
        0x07db,
        0x4180,
        [0x9c, 0x2e, 0xb8, 0x6c, 0xb6, 0x8c, 0x8c, 0x55],
    ),
];

/// `(kind, class, relid, Linux instance, Windows instance)` of the four integration components.
fn ic_table() -> [(IcKind, [u8; 16], u32, [u8; 16], [u8; 16]); 4] {
    [
        (
            IcKind::Heartbeat,
            HEARTBEAT_CLASS,
            HB,
            HEARTBEAT_INSTANCE,
            WINDOWS_INSTANCES[0],
        ),
        (
            IcKind::TimeSync,
            TIMESYNC_CLASS,
            TS,
            TIMESYNC_INSTANCE,
            WINDOWS_INSTANCES[1],
        ),
        (
            IcKind::Shutdown,
            SHUTDOWN_CLASS,
            SD,
            SHUTDOWN_INSTANCE,
            WINDOWS_INSTANCES[2],
        ),
        (
            IcKind::Kvp,
            KVP_CLASS,
            KVP,
            KVP_INSTANCE,
            WINDOWS_INSTANCES[3],
        ),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Ic(IcKind),
    Disk,
    Net,
}

struct Chan {
    role: Role,
    send: Ring,
    recv: Ring,
    ring_gpadl: u32,
    lib: GuestLib,
    /// Packets the guest wrote to its send ring.
    written: u64,
    /// Host packets the guest read from its receive ring.
    received: u64,
    /// Host type-7 packets already completed by the guest (netvsc), oldest first.
    transfers: Vec<Cb>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShutdownPlan {
    Accept,
    Refuse(u32),
    Silent,
}

#[derive(Clone, Debug)]
struct Opts {
    /// Replaces the profile's version ceiling (a mutation of `build_host`).
    ceiling: Option<(u16, u16)>,
    /// Applies [`DropCompletionType`] to the storage responder.
    drop_completion_type: bool,
    /// Never creates the engine (a mutation of `configure_services`).
    no_engine: bool,
    shutdown: ShutdownPlan,
    /// Whether the guest answers heartbeat requests.
    answer_heartbeats: bool,
    /// Pages of the netvsc receive buffer (the real guest registers 16 MiB).
    net_recv_pages: u64,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            ceiling: None,
            drop_completion_type: false,
            no_engine: false,
            shutdown: ShutdownPlan::Accept,
            answer_heartbeats: true,
            net_recv_pages: 64,
        }
    }
}

/// One IC request the guest saw.
#[derive(Clone, Copy, Debug)]
struct IcSeen {
    at: Duration,
    relid: u32,
    msg_type: u16,
    /// The first eight payload bytes (the heartbeat sequence).
    word: u64,
}

struct Rig {
    config: VmConfig,
    opts: Opts,
    host: Host,
    mem: SparseMemory,
    ic: Vec<IcChannel>,
    engine: Option<EngineHost>,
    disk: Option<Arc<Mutex<StorvscResponder>>>,
    storvsc_stats: Arc<Mutex<StorvscStats>>,
    net_stats: Arc<Mutex<NetVspStats>>,
    probe_ids: BTreeMap<u32, ChannelId>,
    results: IcResults,
    log: Vec<String>,
    signals: Vec<u32>,
    now: Duration,
    chans: BTreeMap<u32, Chan>,
    next_pfn: u64,
    next_gpadl: u32,
    /// Every host-to-guest byte in order: SynIC messages tagged `0xffff_ffff`, ring packets tagged with the relid.
    transcript: Vec<u8>,
    ic_seen: Vec<IcSeen>,
    negotiated: BTreeMap<u32, (IcVersion, IcVersion)>,
    net_recv: Option<(u32, Vec<u64>)>,
    net_req_pfn: u64,
    data_pfns: Vec<u64>,
    negotiated_version: Option<u32>,
}

impl Rig {
    /// The monitor's `configure_services` and `offer_windows_devices`, from `config`.
    fn new(config: &VmConfig, opts: &Opts) -> Self {
        let profile = config.effective_offer_profile();
        let windows = config.dialect == GuestDialect::Windows;
        let offers: Vec<Offer> = ic_table()
            .into_iter()
            .filter(|(kind, ..)| profile.offers_by_default(*kind))
            .map(|(_, class, relid, linux, win)| {
                let instance = if profile == OfferProfile::WindowsShaped {
                    win
                } else {
                    linux
                };
                Offer::new(class, instance, relid)
            })
            .collect();
        let mut host = Host::new(offers);
        if profile == OfferProfile::WindowsShaped {
            let (major, minor) = opts.ceiling.unwrap_or(profile.version_ceiling());
            host = host.with_version_ceiling(major, minor);
        }
        let storvsc_stats = Arc::new(Mutex::new(StorvscStats::default()));
        let net_stats = Arc::new(Mutex::new(NetVspStats::default()));
        let mut probe_ids = BTreeMap::new();
        let mut disk = None;
        if windows {
            if let Some(windows_disk) = &config.windows_disk {
                let id = host.offer_probe(SCSI_CLASS, WINDOWS_DISK_INSTANCE, "windows-disk");
                let responder = Arc::new(Mutex::new(
                    StorvscResponder::with_shared_stats(Arc::clone(&storvsc_stats))
                        .with_profile(config.dialect.stor_profile())
                        .with_read_only_disk(windows_disk.make_disk().unwrap()),
                ));
                let boxed: Box<dyn ProbeResponder + Send> = if opts.drop_completion_type {
                    Box::new(DropCompletionType(Box::new(Shared(Arc::clone(&responder)))))
                } else {
                    Box::new(Shared(Arc::clone(&responder)))
                };
                assert!(host.set_probe_responder(id, boxed));
                probe_ids.insert(id.0, id);
                disk = Some(responder);
            }
            if config.windows_netvsc {
                let id = host.offer_probe(NETWORK_CLASS, WINDOWS_NETVSC_INSTANCE, "windows-netvsc");
                let factory = config.netvsc_factory(NetVspLink::new(), Arc::clone(&net_stats));
                assert!(host.set_probe_responder(id, factory.make()));
                probe_ids.insert(id.0, id);
            }
        }
        let engine = (config.ic_engine_enabled() && !opts.no_engine).then(|| {
            EngineHost::new(
                EngineConfig {
                    profile: config.ic_profile(),
                    ..config.ic_engine_config
                },
                config.guest_clock.clone().map(|c| c.0),
            )
        });
        Self {
            config: config.clone(),
            opts: opts.clone(),
            host,
            mem: SparseMemory::new(),
            ic: Vec::new(),
            engine,
            disk,
            storvsc_stats,
            net_stats,
            probe_ids,
            results: IcResults::default(),
            log: Vec::new(),
            signals: Vec::new(),
            now: Duration::ZERO,
            chans: BTreeMap::new(),
            next_pfn: 0x1000,
            next_gpadl: 0xe000,
            transcript: Vec::new(),
            ic_seen: Vec::new(),
            negotiated: BTreeMap::new(),
            net_recv: None,
            net_req_pfn: 0,
            data_pfns: Vec::new(),
            negotiated_version: None,
        }
    }

    fn alloc_pages(&mut self, n: u64) -> Vec<u64> {
        let pfns: Vec<u64> = (self.next_pfn..self.next_pfn + n).collect();
        self.next_pfn += n + 1;
        for p in &pfns {
            self.mem.map_page(*p);
        }
        pfns
    }

    // ---- the guest's control messages ----

    /// The guest posts a channel message; returns the host's replies (and any queued late message) as SynIC payloads.
    fn post(&mut self, msg: &[u8]) -> Vec<Vec<u8>> {
        let mut out = self.host.handle(msg);
        out.extend(self.host.take_pending());
        out.into_iter()
            .map(|m| {
                assert_eq!(m.message_type, 1);
                assert!(m.payload.len() <= 240, "a SynIC slot carries 240 bytes");
                self.transcript.extend_from_slice(&u32::MAX.to_le_bytes());
                self.transcript
                    .extend_from_slice(&(m.payload.len() as u32).to_le_bytes());
                self.transcript.extend_from_slice(&m.payload);
                m.payload
            })
            .collect()
    }

    /// One INITIATE_CONTACT; whether the host accepted it, and the feature flags it answered with.
    fn contact(&mut self, version: u32, features: u32) -> (bool, u32) {
        let replies = self.post(
            &InitiateContact {
                version,
                target_vcpu: 0,
                feature_flags: features,
                ..InitiateContact::default()
            }
            .to_message(),
        );
        assert_eq!(replies.len(), 1, "one VERSION_RESPONSE per attempt");
        match HostMessage::parse(&replies[0]) {
            Some(HostMessage::VersionResponse(r)) => {
                assert_eq!(r.message_connection_id, 1);
                (r.accepted, r.feature_flags)
            }
            other => panic!("not a version response: {other:?}"),
        }
    }

    /// The Windows walker: one attempt per table entry, newest first, until one is accepted. Returns the version.
    fn connect(&mut self, versions: &[u32]) -> Option<u32> {
        for &version in versions {
            let before = self.host.version();
            let (accepted, features) = self.contact(version, 0);
            assert_eq!(features & 1, 0);
            if accepted {
                assert_eq!(self.host.version(), Some(version));
                self.negotiated_version = Some(version);
                return Some(version);
            }
            assert_eq!(
                self.host.version(),
                before,
                "a refusal does not change the recorded version"
            );
        }
        None
    }

    fn request_offers(&mut self) -> Vec<Offer> {
        let replies = self.post(&message::request_offers());
        let mut offers = Vec::new();
        let (last, rest) = replies.split_last().expect("ALL_OFFERS_DELIVERED");
        assert_eq!(
            HostMessage::parse(last),
            Some(HostMessage::AllOffersDelivered),
            "the last message is ALL_OFFERS_DELIVERED"
        );
        for m in rest {
            match HostMessage::parse(m) {
                Some(HostMessage::Offer(o)) => offers.push(*o),
                other => panic!("not an offer: {other:?}"),
            }
        }
        offers
    }

    /// A GPADL over `pfns` for `relid`; the handle. Asserts GPADL_CREATED with status 0.
    fn gpadl(&mut self, relid: u32, pfns: &[u64]) -> u32 {
        self.next_gpadl += 1;
        let handle = self.next_gpadl;
        let mut created = Vec::new();
        for m in message::gpadl_messages(relid, handle, pfns).unwrap() {
            created.extend(self.post(&m));
        }
        assert_eq!(created.len(), 1, "one GPADL_CREATED");
        assert_eq!(
            HostMessage::parse(&created[0]),
            Some(HostMessage::GpadlCreated(message::GpadlCreated {
                relid,
                gpadl: handle,
                status: 0
            }))
        );
        handle
    }

    fn open_message(relid: u32, gpadl: u32, pages: u64) -> Vec<u8> {
        Open {
            relid,
            open_id: relid + 100,
            ring_gpadl: gpadl,
            target_vcpu: 0,
            downstream_offset: u32::try_from(pages / 2).unwrap(),
            user_data: vec![0; 8],
        }
        .to_message()
    }

    fn open_status(replies: &[Vec<u8>], relid: u32) -> u32 {
        assert_eq!(replies.len(), 1);
        match HostMessage::parse(&replies[0]) {
            Some(HostMessage::OpenResult(r)) => {
                assert_eq!((r.relid, r.open_id), (relid, relid + 100));
                r.status
            }
            other => panic!("not an open result: {other:?}"),
        }
    }

    /// The guest takes an offer: a ring GPADL of `pages` pages (half each way), OPEN, and the monitor's reaction.
    fn open(&mut self, offer: &Offer, pages: u64) {
        let relid = offer.relid;
        let role = if let Some(kind) = IcKind::from_class(&offer.class) {
            Role::Ic(kind)
        } else if offer.class == SCSI_CLASS {
            Role::Disk
        } else if offer.class == NETWORK_CLASS {
            Role::Net
        } else {
            panic!(
                "an offer the guest model does not know: {:02x?}",
                offer.class
            );
        };
        let pfns = self.alloc_pages(pages);
        let ring_gpadl = self.gpadl(relid, &pfns);
        let replies = self.post(&Self::open_message(relid, ring_gpadl, pages));
        assert_eq!(Self::open_status(&replies, relid), 0, "OPEN of {relid}");
        let (send, recv) = self
            .host
            .rings(relid)
            .expect("the rings of an open channel");
        let max = match role {
            Role::Ic(_) => ic::MAX_PACKET + 8,
            Role::Disk => MAX_PACKET_LEN,
            Role::Net => hypervkit_netvsp::NETVSC_MAX_PACKET_UNCONFIRMED,
        };
        if let Role::Ic(kind) = role {
            let mut channel = IcChannel::new(relid, kind, send.clone(), recv.clone(), self.now)
                .with_profile(self.config.ic_profile());
            if self.engine.is_some() {
                channel = channel.with_engine();
            }
            self.ic.push(channel);
        }
        self.chans.insert(
            relid,
            Chan {
                role,
                send,
                recv,
                ring_gpadl,
                lib: GuestLib::new(max),
                written: 0,
                received: 0,
                transfers: Vec::new(),
            },
        );
    }

    /// The whole Windows boot of the bus: version walk, offers, every offer opened.
    fn windows_boot(&mut self) -> Vec<Offer> {
        let version = self.connect(&WINDOWS_VERSIONS);
        assert_eq!(
            version,
            Some(5 << 16 | 3),
            "the walker reaches the ceiling by being refused 6.0"
        );
        let offers = self.request_offers();
        for offer in &offers {
            self.open(offer, 16);
        }
        // The test devices' buffers (the guest's own pages).
        self.data_pfns = self.alloc_pages(4);
        self.net_req_pfn = self.alloc_pages(2)[0];
        offers
    }

    /// The guest closes an open channel; the monitor-side state goes with it.
    fn close(&mut self, relid: u32) {
        assert!(self.post(&message::close(relid)).is_empty());
        assert!(
            self.host.rings(relid).is_none(),
            "a closed channel has no rings"
        );
        self.ic.retain(|c| c.relid != relid);
    }

    /// Reopens a closed channel over its old GPADL (a guest service restart).
    fn reopen(&mut self, relid: u32) {
        let chan = &self.chans[&relid];
        let gpadl = chan.ring_gpadl;
        let pages = u64::try_from(chan.send.pages().len() + chan.recv.pages().len()).unwrap();
        let replies = self.post(&Self::open_message(relid, gpadl, pages));
        assert_eq!(Self::open_status(&replies, relid), 0, "reopen of {relid}");
        let (send, recv) = self.host.rings(relid).unwrap();
        let chan = self.chans.get_mut(&relid).unwrap();
        chan.send = send;
        chan.recv = recv;
    }

    // ---- the monitor's servicing pass, then the guest's turn ----

    /// `Monitor::service_channels`: the channels, the engine, then the probes.
    fn service(&mut self) {
        let now = self.now;
        let mut lines = Vec::new();
        let mut signals = Vec::new();
        {
            let mut signal = |relid: u32| {
                signals.push(relid);
                format!("signal event flag {relid}")
            };
            for channel in &mut self.ic {
                channel.service(
                    &mut self.mem,
                    now,
                    &mut self.results,
                    &mut lines,
                    &mut signal,
                );
            }
            if let Some(engine) = self.engine.as_mut() {
                engine.step(
                    &mut self.ic,
                    &mut self.mem,
                    now,
                    &mut self.results,
                    &mut lines,
                    &mut signal,
                );
            }
        }
        self.log.extend(lines);
        self.signals.extend(signals);
        self.host.poll_probes(&mut self.mem);
        for id in self.probe_ids.values() {
            let _ = self.host.drain_probe(*id);
        }
    }

    /// The guest reads its receive ring through the library.
    fn guest_drain(&mut self, relid: u32) {
        let recv = self.chans[&relid].recv.clone();
        let raws = recv.read(&mut self.mem);
        let chan = self.chans.get_mut(&relid).unwrap();
        for raw in &raws {
            chan.received += 1;
            chan.lib.receive(raw);
            self.transcript.extend_from_slice(&relid.to_le_bytes());
            self.transcript
                .extend_from_slice(&(raw.len() as u32).to_le_bytes());
            self.transcript.extend_from_slice(raw);
        }
    }

    /// The guest writes one packet to its send ring.
    fn guest_write(
        &mut self,
        relid: u32,
        ty: u16,
        txid: u64,
        flags: u16,
        off8: u16,
        payload: &[u8],
    ) {
        let chan = self.chans.get_mut(&relid).unwrap();
        assert!(
            chan.send
                .write_packet_at(&mut self.mem, ty, txid, flags, off8, payload),
            "the guest's send ring of {relid} is full"
        );
        chan.written += 1;
    }

    /// An in-band request. With `want` the library allocates an id and the host must complete it; without, the id is 0 and
    /// the flags are still 1, as the library writes them.
    fn inband(&mut self, relid: u32, what: &str, payload: &[u8], want: bool) -> u64 {
        let txid = if want {
            self.chans.get_mut(&relid).unwrap().lib.alloc(what)
        } else {
            0
        };
        self.guest_write(relid, 6, txid, 1, 2, payload);
        txid
    }

    /// A GPA-direct request that wants a completion.
    fn direct(
        &mut self,
        relid: u32,
        what: &str,
        ranges: &[(u32, u32, &[u64])],
        inline: &[u8],
    ) -> u64 {
        let txid = self.chans.get_mut(&relid).unwrap().lib.alloc(what);
        let (off8, body) = gpa_direct(ranges, inline);
        self.guest_write(relid, 9, txid, 1, off8, &body);
        txid
    }

    /// The guest's integration services: negotiate, answer heartbeats, accept shutdown, report no KVP items.
    fn guest_ic(&mut self, relid: u32) {
        let Role::Ic(kind) = self.chans[&relid].role else {
            return;
        };
        let callbacks = std::mem::take(&mut self.chans.get_mut(&relid).unwrap().lib.callbacks);
        for cb in callbacks {
            assert_eq!(cb.ty, 6, "integration packets are in-band");
            assert_eq!(le32(&cb.body, 0), 1, "pipe header flags");
            let size = le32(&cb.body, 4) as usize;
            assert!(8 + size <= cb.body.len());
            let packet = &cb.body[8..8 + size];
            let header = IcHeader::parse_prefix(packet).expect("an IC header");
            assert!(!header.is_reply(), "the host sends requests");
            let payload =
                &packet[ic::HEADER_SIZE..ic::HEADER_SIZE + usize::from(header.payload_size)];
            self.ic_seen.push(IcSeen {
                at: self.now,
                relid,
                msg_type: header.msg_type,
                word: payload.get(..8).map_or(0, |w| le64(w, 0)),
            });
            let (status, body) = if header.msg_type == ic::NEGOTIATE_TYPE {
                let (frames, messages) = ic::negotiate::parse(payload).unwrap();
                let frame = ic::negotiate::pick_highest(&frames, &frames).unwrap();
                let message = ic::negotiate::pick_highest(&messages, &messages).unwrap();
                self.negotiated.insert(relid, (frame, message));
                (0, ic::negotiate::build(&[frame], &[message]).unwrap())
            } else {
                match kind {
                    IcKind::Heartbeat => {
                        if !self.opts.answer_heartbeats {
                            continue;
                        }
                        let mut reply = payload.to_vec();
                        let seq = le64(&reply, 0);
                        reply[..8].copy_from_slice(&(seq + 1).to_le_bytes());
                        (0, reply)
                    }
                    IcKind::Shutdown => match self.opts.shutdown {
                        ShutdownPlan::Accept => (0, payload.to_vec()),
                        ShutdownPlan::Refuse(status) => (status, payload.to_vec()),
                        ShutdownPlan::Silent => continue,
                    },
                    IcKind::Kvp => (
                        ic::kvp::STATUS_NO_MORE_ITEMS,
                        vec![0; ic::kvp::PAYLOAD_SIZE],
                    ),
                    IcKind::TimeSync => (0, payload.to_vec()),
                }
            };
            let reply = ic::write_packet(
                &header.reply(u16::try_from(body.len()).unwrap(), status),
                &body,
            )
            .unwrap();
            self.guest_write(relid, 6, 1, 0, 2, &pipe_packet(&reply));
        }
    }

    /// The netvsc client completes every host packet that asks for it (`VmbChannelPacketComplete`, type 0xb, flags 0).
    fn guest_net(&mut self, relid: u32) {
        if self.chans[&relid].role != Role::Net {
            return;
        }
        let callbacks = std::mem::take(&mut self.chans.get_mut(&relid).unwrap().lib.callbacks);
        for cb in callbacks {
            if cb.ty == 7 && cb.flags & 1 != 0 {
                self.guest_write(relid, 0xb, cb.txid, 0, 2, &nvsp(8, &[(0, 0x6c), (4, 1)]));
            }
            if cb.ty == 7 {
                self.chans.get_mut(&relid).unwrap().transfers.push(cb);
            }
        }
    }

    /// One pass: the monitor serves, then the guest reads and answers.
    fn pump(&mut self) {
        self.service();
        let relids: Vec<u32> = self.chans.keys().copied().collect();
        for relid in relids {
            self.guest_drain(relid);
            self.guest_ic(relid);
            self.guest_net(relid);
        }
    }

    fn tick(&mut self, ms: u64) {
        self.now += Duration::from_millis(ms);
        self.pump();
    }

    /// Runs the clock for `total` ms in steps of 100.
    fn run_for(&mut self, total: u64) {
        for _ in 0..total / 100 {
            self.tick(100);
        }
    }

    // ---- the guest's expectations ----

    /// The completion of `txid` the host sent, once; panics (naming `what`) if there is none.
    fn completion(&mut self, relid: u32, what: &str, txid: u64) -> Vec<u8> {
        self.pump();
        let chan = self.chans.get_mut(&relid).unwrap();
        let Some(at) = chan
            .lib
            .completed
            .iter()
            .position(|(id, _)| u64::from(*id) == txid)
        else {
            panic!(
                "{what}: txid {txid} never completed (pending {:?}, callbacks {:?}, faults {:?})",
                chan.lib.pending,
                chan.lib
                    .callbacks
                    .iter()
                    .map(|c| (c.ty, c.txid))
                    .collect::<Vec<_>>(),
                chan.lib.faults
            );
        };
        chan.lib.completed.remove(at).1
    }

    /// Bytes of guest memory over `pfns` from `offset`.
    fn read_pfns(&self, pfns: &[u64], offset: usize, n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| {
                let at = offset + i;
                self.mem
                    .read(pfns[at / 4096] * 4096 + (at % 4096) as u64, 1)
                    .unwrap()[0]
            })
            .collect()
    }

    // ---- storage ----

    /// A synchronous handshake request; the completion payload.
    fn stor_sync(&mut self, what: &str, payload: &[u8]) -> Vec<u8> {
        let txid = self.inband(DISK, what, payload, true);
        let reply = self.completion(DISK, what, txid);
        assert_eq!(
            reply.len(),
            payload.len(),
            "{what}: the reply is as long as the request"
        );
        reply
    }

    /// The storvsc handshake the Windows driver runs: BEGIN at 48 bytes, the version offers newest first, PROPERTIES and
    /// END at 64. Returns the negotiated version.
    fn storvsc_handshake(&mut self) -> u16 {
        let r = self.stor_sync("BEGIN", &vstor(48, op::BEGIN_INITIALIZATION, 0));
        assert_eq!(le32(&r, 8), 0);
        let mut served = 0;
        for version in [0x0a00u16, 0x0602, 0x0600, 0x0501] {
            let r = self.stor_sync("VERSION", &vstor(48, op::QUERY_PROTOCOL_VERSION, version));
            match le32(&r, 8) {
                0 => {
                    served = version;
                    break;
                }
                s => assert_eq!(s, STATUS_REVISION_MISMATCH, "version {version:#x}"),
            }
        }
        assert_ne!(served, 0, "the host served a version");
        let r = self.stor_sync("PROPERTIES", &vstor(64, op::QUERY_PROPERTIES, 0));
        let max_transfer = le32(&r, 24);
        assert!(
            (1..=0x80_0000).contains(&max_transfer),
            "max_transfer_bytes {max_transfer:#x} is one the guest accepts"
        );
        self.stor_sync("END", &vstor(64, op::END_INITIALIZATION, 0));
        served
    }

    /// One SCSI command with `dtl` bytes expected into the shared data buffer at `offset`. Returns the completion payload
    /// and the bytes the host wrote.
    fn scsi(
        &mut self,
        what: &str,
        addr: [u8; 3],
        cdb: &[u8],
        dtl: u32,
        offset: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let v = vstor_srb(addr, cdb, dtl, u8::from(dtl > 0));
        let txid = if dtl == 0 {
            self.inband(DISK, what, &v, true)
        } else {
            let pages =
                usize::try_from((u64::from(dtl) + u64::from(offset)).div_ceil(4096)).unwrap();
            let pfns = self.data_pfns[..pages].to_vec();
            self.direct(DISK, what, &[(dtl, offset, &pfns)], &v)
        };
        let reply = self.completion(DISK, what, txid);
        assert_eq!(reply.len(), 64, "{what}: a 64-byte completion");
        assert_eq!(le32(&reply, 0), op::COMPLETE_IO);
        let transferred = le32(&reply, 24);
        assert!(
            transferred <= dtl,
            "{what}: {transferred} bytes completed of {dtl} asked"
        );
        let data = self.read_pfns(
            &self.data_pfns.clone(),
            offset as usize,
            transferred as usize,
        );
        (reply, data)
    }

    /// The commands of a Windows disk scan and first reads (`docs/ghidra-scsi-boot-findings.md`).
    fn disk_session(&mut self) {
        let unit = self
            .config
            .windows_disk
            .as_ref()
            .unwrap()
            .make_disk()
            .unwrap();
        // Fill the buffer with a marker so that a command that must not transfer data is seen not to.
        let marker = vec![0xcd; 4096];
        for pfn in self.data_pfns.clone() {
            assert!(self.mem.write(pfn * 4096, &marker));
        }
        let ok = |reply: &[u8]| assert_eq!((reply[14], reply[15]), (1, 0), "SRB_SUCCESS, GOOD");
        let (reply, data) = self.scsi(
            "REPORT LUNS",
            [0; 3],
            &{
                let mut c = vec![0xa0, 0, 0, 0, 0, 0];
                c.extend_from_slice(&16u32.to_be_bytes());
                c.extend_from_slice(&[0, 0]);
                c
            },
            16,
            0,
        );
        ok(&reply);
        assert_eq!(data, disk::report_luns_reply());
        let (reply, data) = self.scsi("INQUIRY", [0; 3], &inquiry_cdb(None, 36), 36, 0);
        ok(&reply);
        assert_eq!(data, disk::standard_inquiry());
        assert_eq!((data[0], data[4]), (0x00, 0x1f), "a disk, 31 more bytes");
        for (page, expected, alloc) in [
            (0x00u8, disk::vpd_supported_pages().to_vec(), 8u16),
            (0x80, unit.vpd_serial(), 36),
            (0x83, unit.vpd_device_id(), 20),
            (0xb1, disk::vpd_device_characteristics().to_vec(), 64),
        ] {
            let (reply, data) = self.scsi(
                "INQUIRY VPD",
                [0; 3],
                &inquiry_cdb(Some(page), alloc),
                u32::from(alloc),
                0,
            );
            ok(&reply);
            assert_eq!(data, expected, "VPD page {page:#x}");
        }
        let (reply, data) = self.scsi(
            "READ CAPACITY(10)",
            [0; 3],
            &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            8,
            0,
        );
        ok(&reply);
        assert_eq!(data, disk::read_capacity_10(SECTORS));
        assert_eq!(u32::from_be_bytes(data[0..4].try_into().unwrap()), 63);
        let (reply, data) = self.scsi("MODE SENSE(6)", [0; 3], &[0x1a, 0, 0x3f, 0, 4, 0], 4, 0);
        ok(&reply);
        assert_eq!(data, [3, 0, 0x80, 0], "write protected");
        // A one-sector read at a page offset, and a two-sector read that crosses into the second page.
        let (reply, data) = self.scsi("READ(10) one", [0; 3], &read10_cdb(3, 1), 512, 0x100);
        ok(&reply);
        assert_eq!(data, sector(3));
        let (reply, data) = self.scsi("READ(10) two", [0; 3], &read10_cdb(10, 2), 1024, 0xe00);
        ok(&reply);
        assert_eq!(data, [sector(10), sector(11)].concat());
        // A write is refused with DATA PROTECT before the backend is asked; the buffer is not transferred.
        let mut cdb = read10_cdb(5, 1);
        cdb[0] = 0x2a;
        let (reply, data) = self.scsi("WRITE(10)", [0; 3], &cdb, 512, 0);
        assert_eq!(
            (reply[14], reply[15]),
            (0x84, 2),
            "CHECK CONDITION with autosense"
        );
        assert_eq!(
            (reply[30], reply[40], reply[41]),
            (7, 0x27, 0),
            "DATA PROTECT, write protected"
        );
        assert!(data.is_empty());
        // No data: TEST UNIT READY in-band, SYNCHRONIZE CACHE.
        let (reply, data) = self.scsi("TEST UNIT READY", [0; 3], &[0; 6], 0, 0);
        ok(&reply);
        assert!(data.is_empty());
        let (reply, _) = self.scsi(
            "SYNCHRONIZE CACHE",
            [0; 3],
            &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            0,
            0,
        );
        ok(&reply);
        // The scan of another target answers as an absent target and the disk does not appear twice.
        let (reply, data) = self.scsi("INQUIRY target 1", [0, 1, 0], &inquiry_cdb(None, 36), 36, 0);
        ok(&reply);
        assert_eq!(
            (data[0], data[4]),
            (0x7f, 0x1f),
            "peripheral qualifier 3: no device"
        );
    }

    // ---- network ----

    /// The Windows `netvsc.sys` probe of `docs/ghidra-netvsc-findings.md` as far as the first OID queries.
    fn netvsc_session(&mut self) {
        let relid = NET;
        // INIT {1, 6.1, 6.1}: a completion of at least 40 bytes, type 2, status 1.
        let txid = self.inband(
            relid,
            "INIT",
            &nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)]),
            true,
        );
        let r = self.completion(relid, "INIT", txid);
        assert!(r.len() >= 40);
        assert_eq!(
            (le32(&r, 0), le32(&r, 0xc)),
            (2, 1),
            "INIT_COMPLETE, status 1"
        );
        // NDIS_CONFIG and NDIS_VER want no completion: flags 1, id 0, and nothing may come back.
        self.inband(
            relid,
            "NDIS_CONFIG",
            &nvsp(40, &[(0, 0x7d), (4, 0x5ea), (0xc, 0x4ec)]),
            false,
        );
        self.inband(
            relid,
            "NDIS_VER",
            &nvsp(40, &[(0, 0x64), (4, 6), (8, 70)]),
            false,
        );
        // The receive buffer, as its own GPADL of this channel.
        let pfns = self.alloc_pages(self.opts.net_recv_pages);
        let handle = self.gpadl(relid, &pfns);
        self.net_recv = Some((handle, pfns));
        let txid = self.inband(
            relid,
            "RECV_BUF",
            &nvsp(40, &[(0, 0x65), (4, handle), (8, 0x1981)]),
            true,
        );
        let r = self.completion(relid, "RECV_BUF", txid);
        assert_eq!(
            (le32(&r, 0), le32(&r, 4)),
            (0x66, 1),
            "RECV_BUF_COMPLETE, status 1"
        );
        let (offset, size, count, end) = (
            le32(&r, 0xc),
            le32(&r, 0x10),
            le32(&r, 0x14),
            le32(&r, 0x18),
        );
        assert!(count > 0 && end == offset + count * size && end <= 16 << 20);
        let send_pfns = self.alloc_pages(16);
        let send_handle = self.gpadl(relid, &send_pfns);
        let txid = self.inband(
            relid,
            "SEND_BUF",
            &nvsp(40, &[(0, 0x68), (4, send_handle)]),
            true,
        );
        let r = self.completion(relid, "SEND_BUF", txid);
        assert_eq!(
            (le32(&r, 0), le32(&r, 4)),
            (0x69, 1),
            "SEND_BUF_COMPLETE, status 1"
        );
        assert!((1..=16 << 20).contains(&le32(&r, 8)));
        // RNDIS INITIALIZE, then the supported list, the first OID probe.
        let m = self.rndis_exchange("RNDIS INITIALIZE", &rndis(2, 1, &[1, 0, 0x4000]));
        assert_eq!(le32(&m, 0), 0x8000_0002);
        assert_eq!(le32(&m, 0xc), 0, "status success");
        let m = self.rndis_exchange(
            "OID_GEN_SUPPORTED_LIST",
            &rndis_query(2, OID_SUPPORTED, 0x100),
        );
        let (status, info) = Self::query_c(&m, 2);
        assert_eq!(status, 0);
        let list: Vec<u32> = info.chunks_exact(4).map(|c| le32(c, 0)).collect();
        for required in [
            OID_LINK_SPEED,
            OID_MEDIA,
            OID_CUR_MAC,
            OID_PERM_MAC,
            OID_FILTER,
        ] {
            assert!(list.contains(&required), "{required:#x} is listed");
        }
        // The probe's OIDs in the guest's order, each into the buffer the guest sized for it.
        let mut macs = Vec::new();
        for (i, (oid, buffer)) in [
            (OID_FRAME_SIZE, 4usize),
            (OID_LINK_SPEED, 4),
            (OID_MEDIA, 4),
            (OID_CUR_MAC, 6),
            (OID_PERM_MAC, 6),
        ]
        .into_iter()
        .enumerate()
        {
            let req = 10 + i as u32;
            let m = self.rndis_exchange("OID query", &rndis_query(req, oid, buffer));
            let (status, info) = Self::query_c(&m, req);
            assert_eq!(status, 0, "listed OID {oid:#x} succeeds");
            assert!(
                info.len() <= buffer,
                "OID {oid:#x}: {} bytes into {buffer}",
                info.len()
            );
            match oid {
                OID_LINK_SPEED => assert_ne!(le32(&info, 0), 0),
                OID_MEDIA => assert_eq!(le32(&info, 0), 0, "connected"),
                OID_CUR_MAC | OID_PERM_MAC => macs.push(info),
                _ => {}
            }
        }
        assert_eq!(macs, [MAC.to_vec(), MAC.to_vec()]);
        let m = self.rndis_exchange(
            "SET packet filter",
            &rndis(5, 30, &[OID_FILTER, 4, 0x14, 0, 0x0d]),
        );
        assert_eq!((le32(&m, 0), le32(&m, 0xc)), (0x8000_0005, 0));
        let m = self.rndis_exchange("KEEPALIVE", &rndis(8, 31, &[]));
        assert_eq!((le32(&m, 0), le32(&m, 0xc)), (0x8000_0008, 0));
    }

    fn query_c(m: &[u8], req_id: u32) -> (u32, Vec<u8>) {
        assert_eq!(le32(m, 0), 0x8000_0004, "QUERY_C");
        assert_eq!(le32(m, 4) as usize, m.len());
        assert_eq!(le32(m, 8), req_id);
        let (len, off) = (le32(m, 0x10) as usize, le32(m, 0x14) as usize);
        assert!(
            8 + off + len <= m.len(),
            "the information lies inside the message"
        );
        (le32(m, 0xc), m[8 + off..8 + off + len].to_vec())
    }

    /// Sends one RNDIS control message as a GPA-direct packet and returns the RNDIS answer the host placed in the
    /// receive buffer. The host's reply pair is a type-7 transfer-page packet and the completion; the guest completes the
    /// transfer packet in the same pass.
    fn rndis_exchange(&mut self, what: &str, message: &[u8]) -> Vec<u8> {
        let txid = self.rndis_send(what, message);
        let completion = self.completion(NET, what, txid);
        assert_eq!(
            &completion[0..8],
            &[0x6c, 0, 0, 0, 1, 0, 0, 0],
            "{what}: NVSP completion"
        );
        let transfer = self
            .chans
            .get_mut(&NET)
            .unwrap()
            .transfers
            .pop()
            .unwrap_or_else(|| panic!("{what}: no transfer-page packet"));
        assert_eq!(
            transfer.flags & 1,
            1,
            "{what}: the transfer packet asks for its completion"
        );
        let (len, off) = (
            le32(&transfer.body, 8) as usize,
            le32(&transfer.body, 12) as usize,
        );
        let (_, pfns) = self.net_recv.clone().unwrap();
        self.read_pfns(&pfns, off, len)
    }

    fn rndis_send(&mut self, what: &str, message: &[u8]) -> u64 {
        assert!(self.mem.write(self.net_req_pfn * 4096, message));
        self.direct(
            NET,
            what,
            &[(
                u32::try_from(message.len()).unwrap(),
                0,
                &[self.net_req_pfn],
            )],
            &nvsp(40, &[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
        )
    }

    // ---- teardown and the closing invariants ----

    /// CLOSE every channel, tear down every GPADL, UNLOAD.
    fn teardown(&mut self) {
        let relids: Vec<u32> = self.chans.keys().copied().collect();
        for relid in &relids {
            self.close(*relid);
        }
        let gpadls: Vec<(u32, u32)> = (0xe001..=self.next_gpadl)
            .filter_map(|h| {
                let relid = self
                    .chans
                    .iter()
                    .find(|(_, c)| c.ring_gpadl == h)
                    .map(|(r, _)| *r)
                    .or(Some(NET))?;
                Some((relid, h))
            })
            .collect();
        for (relid, gpadl) in gpadls {
            let replies = self.post(&message::gpadl_teardown(relid, gpadl));
            assert_eq!(replies.len(), 1);
            assert_eq!(
                HostMessage::parse(&replies[0]),
                Some(HostMessage::GpadlTorndown { gpadl })
            );
        }
        let replies = self.post(&message::unload());
        assert_eq!(replies.len(), 1);
        assert_eq!(
            HostMessage::parse(&replies[0]),
            Some(HostMessage::UnloadResponse)
        );
        assert_eq!(self.host.version(), None);
        assert!(self.host.channels().is_empty());
        assert!(!self.host.offers_requested());
        assert_eq!(self.host.pending_len(), 0);
    }

    /// Every channel's library saw no fault, and every request that wanted a completion got exactly one.
    fn assert_library_clean(&self) {
        for (relid, chan) in &self.chans {
            assert!(
                chan.lib.faults.is_empty(),
                "channel {relid}: {:?}",
                chan.lib.faults
            );
            assert!(
                chan.lib.pending.is_empty(),
                "channel {relid} still waits for {:?}",
                chan.lib.pending
            );
            assert_eq!(
                chan.lib.done + chan.lib.pending.len() as u64,
                chan.lib.requests
            );
        }
    }

    /// The probe counters of one channel against what the guest model wrote and read.
    fn assert_probe_accounting(&self, relid: u32) {
        let chan = &self.chans[&relid];
        let stats = self.host.probe_stats(self.probe_ids[&relid]).unwrap();
        assert_eq!(
            stats.packets_seen, chan.written,
            "channel {relid}: every guest packet was read once"
        );
        assert_eq!(
            stats.replies_sent, chan.received,
            "channel {relid}: every reply the host wrote the guest read"
        );
        assert_eq!(stats.replies_dropped, 0, "channel {relid}");
        assert_eq!(stats.memory_failures, 0, "channel {relid}");
        assert_eq!(stats.replies_deferred, 0, "channel {relid}");
    }

    fn engine_report(&self) -> hypervkit_monitor::vm::EngineReport {
        self.engine.as_ref().expect("the engine ran").report()
    }

    /// One heartbeat request per interval since the first, give or take one at either end of the run.
    fn assert_heartbeat_cadence(&self) {
        let beats = self.heartbeats();
        let first = beats.first().map_or(self.now, |b| b.at);
        let expected = ((self.now - first).as_millis() / 1_000) as usize + 1;
        assert!(
            !beats.is_empty() && beats.len().abs_diff(expected) <= 1,
            "{} heartbeats in {:?} of run, {expected} expected at a 1 s interval",
            beats.len(),
            self.now
        );
    }

    fn heartbeats(&self) -> Vec<IcSeen> {
        self.ic_seen
            .iter()
            .filter(|s| s.relid == HB && s.msg_type == ic::heartbeat::MESSAGE_TYPE)
            .copied()
            .collect()
    }
}

// ---- the scenario ----------------------------------------------------------------------------------------------------

/// The whole Windows session: boot, negotiation, services for ten seconds, disk, network, shutdown, teardown.
fn windows_session(opts: &Opts) -> (Rig, Arc<Mutex<Counts>>) {
    let counts = Arc::new(Mutex::new(Counts::default()));
    let config = windows_config(&counts);
    let mut rig = Rig::new(&config, opts);
    let offers = rig.windows_boot();
    // The offers: four components then the two devices, each with its own relid.
    let relids: Vec<u32> = offers.iter().map(|o| o.relid).collect();
    assert_eq!(relids, [HB, TS, SD, KVP, DISK, NET]);
    assert_eq!(offers[4].class, SCSI_CLASS);
    assert_eq!(offers[4].instance, WINDOWS_DISK_INSTANCE);
    assert_eq!(offers[5].class, NETWORK_CLASS);
    assert_eq!(offers[5].instance, WINDOWS_NETVSC_INSTANCE);
    for (offer, (_, class, _, _, instance)) in offers.iter().zip(ic_table()) {
        assert_eq!((offer.class, offer.instance), (class, instance));
    }
    // The services negotiate 300 ms after their channel opened.
    rig.tick(100);
    assert!(
        rig.ic_seen.is_empty(),
        "nothing before the negotiation delay"
    );
    rig.tick(300);
    rig.tick(100);
    assert_eq!(
        rig.negotiated.len(),
        4,
        "the guest saw a negotiation request on each service"
    );
    // The devices.
    assert_eq!(
        rig.storvsc_handshake(),
        0x0602,
        "0x0A00 is refused and 0x0602 served"
    );
    rig.disk_session();
    rig.netvsc_session();
    rig.run_for(10_000);
    // The shutdown request.
    let shutdown = rig
        .ic
        .iter_mut()
        .find(|c| c.kind == IcKind::Shutdown)
        .unwrap();
    shutdown.request_shutdown();
    rig.tick(100);
    match opts.shutdown {
        ShutdownPlan::Silent => rig.run_for(61_000),
        _ => rig.run_for(5_000),
    }
    (rig, counts)
}

#[test]
fn a_windows_guest_boots_the_bus_and_every_service_answers_and_the_run_ends_cleanly() {
    let (mut rig, counts) = windows_session(&Opts::default());

    // The bus: 6.0 was refused and 5.3 taken; the host never saw a version it should not.
    assert_eq!(rig.negotiated_version, Some(5 << 16 | 3));

    // The library saw nothing it would fault on and every request that wanted a completion got exactly one.
    rig.assert_library_clean();
    for relid in [DISK, NET] {
        rig.assert_probe_accounting(relid);
    }

    // The storage responder: handshake counted, every SRB answered, counters add up.
    let stor = *rig.storvsc_stats.lock().unwrap();
    assert_eq!(
        (
            stor.begin_init,
            stor.query_version,
            stor.query_properties,
            stor.end_init
        ),
        (1, 2, 1, 1)
    );
    assert_eq!(stor.refused_version, 1);
    assert_eq!(
        stor.answered_srb, 14,
        "REPORT LUNS, INQUIRY, 4 VPD, RC10, MODE SENSE, 2 READ, WRITE, TUR, SYNC, absent target"
    );
    assert_eq!(
        stor.replies() + stor.dropped(),
        stor.packets,
        "replies plus drops is every packet"
    );
    assert_eq!(stor.dropped(), 0);
    assert_eq!(stor.refused_oversize, 0);
    let disk_stats = rig
        .disk
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .disk_stats()
        .unwrap();
    assert_eq!(disk_stats.reads, 2);
    assert_eq!(disk_stats.read_bytes, 512 + 1024);
    assert_eq!(disk_stats.writes_refused, 1);
    assert_eq!(disk_stats.other_address, 1);
    assert_eq!(disk_stats.backend_errors, 0);
    {
        let counts = counts.lock().unwrap();
        assert_eq!(
            (counts.writes, counts.flushes),
            (0, 0),
            "the disk is never written or flushed"
        );
        assert_eq!(counts.reads, 2, "one backend read per READ command");
    }

    // The netvsc responder: the same accounting.
    let net = *rig.net_stats.lock().unwrap();
    assert_eq!(net.accounted(), net.packets);
    assert_eq!((net.init_accepted, net.recv_buf, net.send_buf), (1, 1, 1));
    assert_eq!((net.ndis_config, net.ndis_ver), (1, 1));
    assert_eq!(net.dropped(), 0);
    assert_eq!(net.completions_unmatched, 0);
    assert_eq!(
        net.completions_matched, net.rndis_answered,
        "every transfer packet was completed"
    );
    assert_eq!(net.refused_oversize, 0);

    // The engine: heartbeats at the interval, the sequence stepping by two, no fault, no time sample.
    let beats = rig.heartbeats();
    rig.assert_heartbeat_cadence();
    for pair in beats.windows(2) {
        let gap = pair[1].at - pair[0].at;
        assert!(
            (Duration::from_millis(1_000)..=Duration::from_millis(1_100)).contains(&gap),
            "heartbeats {gap:?} apart"
        );
        assert_eq!(pair[1].word, pair[0].word + 2, "the sequence steps by two");
    }
    assert_eq!(
        beats[0].word, 2,
        "the host's counter adds 2 before the first send"
    );
    let engine = rig.engine_report();
    assert_eq!(engine.guest_state, Some(GuestState::Responsive));
    assert_eq!(engine.stats.heartbeat_misses, 0);
    assert_eq!(
        engine.stats.bad_packets + engine.stats.bad_replies + engine.stats.not_negotiated,
        0
    );
    assert_eq!(
        engine.stats.unexpected_replies
            + engine.stats.unexpected_requests
            + engine.stats.events_dropped,
        0
    );
    assert_eq!(engine.send_failed, 0);
    assert_eq!(
        engine.harvests.len(),
        4,
        "the first KVP harvest read all four pools"
    );
    assert!(
        !rig.ic_seen
            .iter()
            .any(|s| s.msg_type == ic::timesync::MESSAGE_TYPE),
        "no time sample reaches the guest without a configured clock"
    );
    assert!(
        rig.log
            .iter()
            .any(|l| l.contains("no guest clock configured")),
        "the report says why: {:?}",
        rig.log
    );

    // The shutdown request: sent once, accepted, nothing after it.
    let requests: Vec<_> = rig
        .ic_seen
        .iter()
        .filter(|s| s.msg_type == ic::shutdown::MESSAGE_TYPE)
        .collect();
    assert_eq!(requests.len(), 1, "one shutdown request");
    assert_eq!(engine.shutdown, Some(ShutdownOutcome::Accepted));
    assert_eq!(rig.results.shutdown_reply, Some(0));

    // The end.
    rig.teardown();
}

#[test]
fn a_refused_or_ignored_shutdown_ends_as_the_guest_answered() {
    for (plan, outcome, reply) in [
        (
            ShutdownPlan::Refuse(0x8000_4005),
            Some(ShutdownOutcome::Refused(0x8000_4005)),
            Some(0x8000_4005),
        ),
        (ShutdownPlan::Silent, Some(ShutdownOutcome::Timeout), None),
    ] {
        let (mut rig, _) = windows_session(&Opts {
            shutdown: plan,
            ..Opts::default()
        });
        rig.assert_library_clean();
        assert_eq!(rig.engine_report().shutdown, outcome, "{plan:?}");
        assert_eq!(rig.results.shutdown_reply, reply);
        assert_eq!(
            rig.ic_seen
                .iter()
                .filter(|s| s.msg_type == ic::shutdown::MESSAGE_TYPE)
                .count(),
            1,
            "{plan:?}: one request, never repeated"
        );
        rig.teardown();
    }
}

#[test]
fn no_packet_the_host_sends_is_one_a_windows_guest_would_fault_on() {
    let (rig, _) = windows_session(&Opts::default());
    let mut seen = BTreeMap::new();
    for (relid, chan) in &rig.chans {
        assert!(chan.lib.faults.is_empty());
        seen.insert(*relid, chan.received);
    }
    // Replay the whole transcript against the size limits and the type rule, independently of the library model.
    let mut at = 0;
    let t = &rig.transcript;
    let mut checked = 0;
    while at < t.len() {
        let tag = le32(t, at);
        let len = le32(t, at + 4) as usize;
        let bytes = &t[at + 8..at + 8 + len];
        at += 8 + len;
        if tag == u32::MAX {
            assert!(len <= 240);
            continue;
        }
        checked += 1;
        let ty = le16(bytes, 0);
        let off = usize::from(le16(bytes, 2)) * 8;
        let total = usize::from(le16(bytes, 4)) * 8;
        assert!([6u16, 7, 0xb].contains(&ty), "channel {tag}: type {ty}");
        assert_eq!(
            total, len,
            "channel {tag}: the descriptor says how long the packet is"
        );
        assert!(
            (0x10..=total).contains(&off),
            "channel {tag}: data offset {off}"
        );
        let limit = match rig.chans[&tag].role {
            Role::Disk => 0x40,
            Role::Net => 0x8008,
            Role::Ic(_) => 0x3408,
        };
        assert!(
            total - off <= limit,
            "channel {tag}: payload {:#x} over {limit:#x}",
            total - off
        );
        if rig.chans[&tag].role == Role::Disk {
            assert!(
                [0xb].contains(&ty),
                "the storage channel only ever completes: type {ty}"
            );
        }
    }
    assert_eq!(checked, seen.values().sum::<u64>());
}

// ---- the same session under the default dialect ----------------------------------------------------------------------

/// What the Linux dialect offers and sends to a guest that walks the same version table and opens every offer.
fn linux_session(config: &VmConfig) -> Rig {
    let mut rig = Rig::new(config, &Opts::default());
    assert_eq!(
        rig.connect(&WINDOWS_VERSIONS),
        Some(6 << 16),
        "with no ceiling the first version of the table is taken, as before profiles existed"
    );
    let offers = rig.request_offers();
    for offer in &offers {
        rig.open(offer, 16);
    }
    rig.tick(400);
    rig.tick(100);
    rig.run_for(60_000);
    rig
}

#[test]
fn under_the_default_dialect_no_windows_channel_is_offered_and_the_bytes_are_the_golden_bytes() {
    let rig = linux_session(&VmConfig::default());
    assert_eq!(rig.chans.len(), 2, "heartbeat and time sync only");
    assert_eq!(rig.host.offered_relids(), [HB, TS]);
    assert!(rig.engine.is_none(), "no engine under the default dialect");
    assert!(
        rig.ic
            .iter()
            .all(|c| !c.is_engine() && c.profile() == IcProfile::LinuxObserved)
    );
    assert!(rig.host.version_ceiling().is_none());
    assert_eq!(rig.host.version(), Some(6 << 16));
    assert_eq!(OfferProfile::default(), OfferProfile::LinuxObserved);
    // Nothing the Windows dialect adds exists: no SCSI, no network, no shutdown, no KVP.
    assert!(rig.probe_ids.is_empty());
    for offer_relid in [SD, KVP, DISK, NET] {
        assert!(!rig.chans.contains_key(&offer_relid));
    }

    // The single-stage exchange: negotiate, one heartbeat (sequence 1), one time sample, nothing periodic in a minute.
    assert_eq!(rig.results.heartbeat_reply, Some(2));
    assert!(rig.results.timesync_ok);
    let beats = rig.heartbeats();
    assert_eq!(beats.len(), 1);
    assert_eq!(beats[0].word, 1);
    let samples = rig
        .ic_seen
        .iter()
        .filter(|s| s.msg_type == ic::timesync::MESSAGE_TYPE)
        .count();
    assert_eq!(
        samples, 1,
        "the legacy single time sample, exactly as before"
    );

    // The heartbeat request's bytes: IC header (frame 3.0, type 1, message 3.0, 40 bytes, status 0, transaction 1,
    // flags 3) and the 40-byte payload with sequence 1; the same bytes the monitor's own golden test pins.
    let mut golden = vec![3, 0, 0, 0, 1, 0, 3, 0, 0, 0, 40, 0, 0, 0, 0, 0, 1, 3, 0, 0];
    golden.extend_from_slice(&1u64.to_le_bytes());
    golden.extend_from_slice(&[0; 32]);
    let found = rig
        .transcript
        .windows(golden.len())
        .any(|w| w == &golden[..]);
    assert!(found, "the golden heartbeat request is on the ring");

    // The whole host-to-guest transcript, pinned.
    assert_eq!(
        (rig.transcript.len(), fnv1a(&rig.transcript)),
        LINUX_GOLDEN,
        "the default dialect's bytes changed"
    );
}

/// `(length, FNV-1a)` of the Linux transcript. Measured 2026-12-20 on a `git archive` copy of 9aa07b6 with this file (`cargo test -p hypervkit-monitor --test windows_guest_model`).
const LINUX_GOLDEN: (usize, u64) = (904, 5_790_994_745_403_663_559);

#[test]
fn the_windows_fields_do_not_reach_the_default_dialect() {
    let counts = Arc::new(Mutex::new(Counts::default()));
    let mut with_fields = windows_config(&counts);
    with_fields.dialect = GuestDialect::Linux;
    // The boot refuses these fields without the Windows dialect, and the monitor offers nothing for them.
    assert!(with_fields.check_windows().is_err());
    assert!(!with_fields.ic_engine_enabled());
    assert_eq!(
        with_fields.effective_offer_profile(),
        OfferProfile::LinuxObserved
    );
    let plain = linux_session(&VmConfig::default());
    let tuned = linux_session(&with_fields);
    assert_eq!(plain.transcript, tuned.transcript);
    assert_eq!(counts.lock().unwrap().reads, 0);
}

#[test]
fn only_the_windows_dialect_carries_a_version_ceiling_and_the_other_offers_are_refused_to_open() {
    let mut rig = Rig::new(&VmConfig::default(), &Opts::default());
    assert!(rig.connect(&[6 << 16]).is_some());
    rig.request_offers();
    // Relids that were never offered are refused at OPEN, ring GPADL or not.
    for relid in [SD, KVP, DISK, NET, 99] {
        let pfns = rig.alloc_pages(16);
        let gpadl = rig.gpadl(relid, &pfns);
        let replies = rig.post(&Rig::open_message(relid, gpadl, 16));
        assert_eq!(
            Rig::open_status(&replies, relid),
            hypervkit_vmbus_protocol::message::OPEN_REFUSED
        );
    }
    assert!(rig.host.channels().is_empty());
}

// ---- negative scenarios ----------------------------------------------------------------------------------------------

#[test]
fn a_guest_that_asks_above_the_ceiling_is_refused_until_it_walks_down() {
    let counts = Arc::new(Mutex::new(Counts::default()));
    let mut rig = Rig::new(&windows_config(&counts), &Opts::default());
    // Every version above 5.3, and some that were never versions: refused, and nothing is recorded.
    for version in [
        6 << 16,
        6 << 16 | 1,
        7 << 16,
        0xffff_ffff,
        0,
        5 << 16 | 4,
        5 << 16 | 0x100,
    ] {
        assert_eq!(rig.contact(version, 0), (false, 0), "{version:#x}");
        assert_eq!(rig.host.version(), None);
    }
    // Asking again after a refusal is refused again; the host keeps no memory of the attempt.
    assert!(!rig.contact(6 << 16, 0).0);
    // An offer request without a version must not give a guest anything to open.
    let offers = rig.request_offers();
    assert_eq!(rig.host.version(), None);
    for offer in &offers {
        let pfns = rig.alloc_pages(16);
        let gpadl = rig.gpadl(offer.relid, &pfns);
        let replies = rig.post(&Rig::open_message(offer.relid, gpadl, 16));
        // The host's own state machine does not require a version to open: the guest model never does this. What must
        // hold is that the open is answered once and never panics.
        assert_eq!(replies.len(), 1);
    }
    // Each entry at or below the ceiling that the host knows is accepted, and a downgrade after acceptance is possible.
    for version in [5 << 16 | 3, 5 << 16 | 2, 4 << 16 | 1, 13] {
        assert_eq!(rig.contact(version, 0), (true, 0), "{version:#x}");
        assert_eq!(rig.host.version(), Some(version));
    }
    // 5.1 and 5.0 are in the host's table (the guest's own table has neither) and are below the ceiling.
    assert!(rig.contact(5 << 16 | 1, 0).0);
    // Unload and start again: the ceiling is a property of the host, not of the connection.
    assert_eq!(rig.post(&message::unload()).len(), 1);
    assert!(!rig.contact(6 << 16, 0).0);
    assert!(rig.contact(5 << 16 | 3, 0).0);
}

#[test]
fn a_refused_feature_is_not_granted_and_the_guest_goes_on_without_it() {
    let counts = Arc::new(Mutex::new(Counts::default()));
    let mut rig = Rig::new(&windows_config(&counts), &Opts::default());
    // The guest in its restricted mode asks for feature flags 0x10 (and everything else); the reply grants none, so the
    // negotiated set (requested AND granted) is empty and it carries on.
    for features in [0x10, 0x1, 0xffff_ffff] {
        let (accepted, granted) = rig.contact(5 << 16 | 3, features);
        assert!(accepted);
        assert_eq!(granted, 0, "features {features:#x}");
        assert_eq!(features & granted, 0);
    }
    // The whole session still works afterwards.
    let offers = rig.request_offers();
    for offer in &offers {
        rig.open(offer, 16);
    }
    rig.tick(500);
    assert_eq!(rig.negotiated.len(), 4);
    // An NVSP version range that excludes 6.1 is answered, with a refusal, exactly once; the retry at 6.1 succeeds.
    rig.net_req_pfn = rig.alloc_pages(2)[0];
    let txid = rig.inband(
        NET,
        "INIT 5.0",
        &nvsp(28, &[(0, 1), (4, 0x50000), (8, 0x50000)]),
        true,
    );
    let r = rig.completion(NET, "INIT 5.0", txid);
    assert_eq!(le32(&r, 0), 2);
    assert_ne!(le32(&r, 0xc), 1, "the range excludes 6.1: not accepted");
    let txid = rig.inband(
        NET,
        "INIT 6.1",
        &nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)]),
        true,
    );
    let r = rig.completion(NET, "INIT 6.1", txid);
    assert_eq!(le32(&r, 0xc), 1);
    // A receive buffer on a handle the guest never created is refused with a failure status, still with one completion.
    let txid = rig.inband(
        NET,
        "RECV_BUF bad",
        &nvsp(40, &[(0, 0x65), (4, 0xdead), (8, 0x1981)]),
        true,
    );
    let r = rig.completion(NET, "RECV_BUF bad", txid);
    assert_eq!(
        (le32(&r, 0), le32(&r, 4)),
        (0x66, hypervkit_netvsp::NVSP_STATUS_FAIL)
    );
    // A storage protocol version the host does not serve is refused with the mismatch status and the next is served.
    assert_eq!(rig.storvsc_handshake(), 0x0602);
    rig.assert_library_clean();
    let net = *rig.net_stats.lock().unwrap();
    assert_eq!(
        (net.init_refused, net.init_accepted, net.recv_buf_refused),
        (1, 1, 1)
    );
    assert_eq!(net.accounted(), net.packets);
}

#[test]
fn garbage_in_the_middle_of_the_handshake_changes_nothing_and_the_session_still_completes() {
    let counts = Arc::new(Mutex::new(Counts::default()));
    let mut rig = Rig::new(&windows_config(&counts), &Opts::default());
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    // A message the host must answer with nothing, whatever the connection state: short bodies of every kind it parses,
    // kinds it does not know, and the right kinds naming objects that do not exist.
    let mut garbage = |rig: &mut Rig, rounds: usize| {
        for _ in 0..rounds {
            let kind = [5u32, 7, 9, 11, 13, 14, 100, 0x7fff_ffff][rng.below(8)];
            let len = rng.below(0x30);
            let mut m: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if m.len() >= 4 {
                m[0..4].copy_from_slice(&kind.to_le_bytes());
            }
            // INITIATE_CONTACT is sent only too short to parse: a whole one is a real contact.
            if kind == 14 {
                m.truncate(rng.below(0x28));
            }
            let _ = rig.host.handle(&m);
        }
        for m in [
            message::gpadl_body(1, 0xdead_beef, &[0; 16]),
            message::close(77),
            message::gpadl_teardown(77, 0xfeed),
            GuestMessage::RelIdReleased { relid: 99 }.to_message(),
            Rig::open_message(99, 0xdead, 4),
            Rig::open_message(DISK, 0xdead, 4),
        ] {
            let out = rig.host.handle(&m);
            assert!(out.iter().all(|r| r.payload.len() <= 240));
        }
    };
    garbage(&mut rig, 300);
    assert_eq!(rig.host.version(), None);
    assert_eq!(rig.connect(&WINDOWS_VERSIONS), Some(5 << 16 | 3));
    garbage(&mut rig, 300);
    assert_eq!(rig.host.version(), Some(5 << 16 | 3));
    let offers = rig.request_offers();
    assert_eq!(offers.len(), 6);
    garbage(&mut rig, 300);
    for offer in &offers {
        rig.open(offer, 16);
        garbage(&mut rig, 20);
    }
    assert_eq!(
        rig.host.channels().len(),
        6,
        "garbage opened and closed nothing"
    );
    rig.data_pfns = rig.alloc_pages(4);
    rig.net_req_pfn = rig.alloc_pages(2)[0];
    // Garbage on the rings: random packets of random types, with no id the library allocated and no completion wanted.
    for round in 0..200u32 {
        for relid in [HB, TS, SD, KVP, DISK, NET] {
            let len = rng.below(200);
            let mut payload: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // Keep the storage and network state machines where the guest left them: an operation word they ignore.
            if matches!(relid, DISK | NET) && payload.len() >= 4 {
                payload[0..4].copy_from_slice(&(0x1000 + round).to_le_bytes());
            }
            let ty = [6u16, 7, 9, 0xb, 0, 8, 10, 0xffff][rng.below(8)];
            let chan = rig.chans.get_mut(&relid).unwrap();
            let ok = chan.send.write_packet(&mut rig.mem, ty, 0, 0, &payload);
            chan.written += u64::from(ok);
        }
        rig.tick(100);
    }
    // Garbage does not wedge the services: the negotiation completed and the heartbeat is answered and judged responsive.
    assert_eq!(rig.negotiated.len(), 4);
    rig.run_for(3_000);
    let engine = rig.engine_report();
    assert_eq!(engine.guest_state, Some(GuestState::Responsive));
    assert!(
        engine.stats.bad_packets > 0,
        "the engine counted the garbage: {:?}",
        engine.stats
    );
    // The library saw nothing it would fault on from the host, whatever the guest wrote.
    for (relid, chan) in &rig.chans {
        assert!(
            chan.lib.faults.is_empty(),
            "channel {relid}: {:?}",
            chan.lib.faults
        );
    }
    // And the devices still do their jobs.
    assert_eq!(rig.storvsc_handshake(), 0x0602);
    rig.disk_session();
    rig.netvsc_session();
    rig.assert_library_clean();
    let stor = *rig.storvsc_stats.lock().unwrap();
    assert_eq!(stor.replies() + stor.dropped(), stor.packets);
    let net = *rig.net_stats.lock().unwrap();
    assert_eq!(net.accounted(), net.packets);
    rig.teardown();
}

#[test]
fn a_channel_closed_and_reopened_serves_again() {
    let counts = Arc::new(Mutex::new(Counts::default()));
    let mut rig = Rig::new(&windows_config(&counts), &Opts::default());
    rig.windows_boot();
    rig.tick(500);
    rig.storvsc_handshake();
    rig.disk_session();
    rig.netvsc_session();
    // The guest closes the storage channel and the heartbeat channel, as at a device or service restart.
    rig.close(DISK);
    rig.close(HB);
    assert_eq!(rig.host.rings(DISK), None);
    // A closed channel is not polled and a closed ring is not written: a packet the guest wrote before closing is read
    // once, and none is read after.
    rig.run_for(2_000);
    let seen = rig
        .host
        .probe_stats(rig.probe_ids[&DISK])
        .unwrap()
        .packets_seen;
    rig.run_for(1_000);
    assert_eq!(
        rig.host
            .probe_stats(rig.probe_ids[&DISK])
            .unwrap()
            .packets_seen,
        seen
    );
    // Reopened over the old GPADL, the storage channel starts again with BEGIN_INITIALIZATION at 48 bytes, as a new
    // driver instance does, and must be served.
    rig.reopen(DISK);
    assert_eq!(
        rig.host
            .channels()
            .iter()
            .filter(|c| c.open.relid == DISK)
            .count(),
        1
    );
    assert_eq!(
        rig.storvsc_handshake(),
        0x0602,
        "a reopened storage channel completes a fresh handshake"
    );
    rig.disk_session();
    rig.assert_library_clean();
    rig.assert_probe_accounting(DISK);
}

#[test]
fn five_thousand_seeded_shuffles_never_panic_and_keep_the_invariants() {
    let mut master = Rng(0x2545_f491_4f6c_dd1d);
    let mut replies_seen = 0u64;
    let mut dropped_seen = 0u64;
    for round in 0..5_000u32 {
        let seed = master.next();
        let (replies, dropped) = shuffle_round(seed, round);
        replies_seen += replies;
        dropped_seen += dropped;
    }
    // The shuffles are neither all answered nor all dropped: both paths ran.
    assert!(replies_seen > 5_000, "{replies_seen} replies");
    assert!(dropped_seen > 5_000, "{dropped_seen} drops");
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Begin,
    Version(u16),
    Properties,
    End,
    Scsi(u8),
    NetInit,
    NetConfig,
    NetRecv,
    NetSend,
    Rndis(u8),
    HeartbeatReply,
    Garbage,
    Pump,
    Tick,
}

fn shuffle_round(seed: u64, round: u32) -> (u64, u64) {
    let mut rng = Rng(seed | 1);
    let counts = Arc::new(Mutex::new(Counts::default()));
    let mut rig = Rig::new(
        &windows_config(&counts),
        &Opts {
            net_recv_pages: 8,
            ..Opts::default()
        },
    );
    rig.windows_boot();
    rig.net_req_pfn = rig.alloc_pages(2)[0];
    let pfns = rig.alloc_pages(8);
    let recv_handle = rig.gpadl(NET, &pfns);
    rig.net_recv = Some((recv_handle, pfns));
    let send_pfns = rig.alloc_pages(16);
    let send_handle = rig.gpadl(NET, &send_pfns);

    let mut steps = vec![
        Step::Begin,
        Step::Version(0x0a00),
        Step::Version(0x0602),
        Step::Properties,
        Step::End,
        Step::NetInit,
        Step::NetConfig,
        Step::NetRecv,
        Step::NetSend,
        Step::HeartbeatReply,
    ];
    steps.extend((0..8).map(Step::Scsi));
    steps.extend((0..5).map(Step::Rndis));
    steps.extend([Step::Pump, Step::Pump, Step::Tick, Step::Tick]);
    // A variant of the round: duplicated steps and garbage.
    for _ in 0..rng.below(4) {
        let at = rng.below(steps.len());
        steps.push(steps[at]);
    }
    for _ in 0..rng.below(3) {
        steps.push(Step::Garbage);
    }
    rng.shuffle(&mut steps);

    let mut hb_ids = 0u64;
    for step in steps {
        match step {
            Step::Begin => {
                rig.inband(DISK, "BEGIN", &vstor(48, op::BEGIN_INITIALIZATION, 0), true);
            }
            Step::Version(v) => {
                rig.inband(
                    DISK,
                    "VERSION",
                    &vstor(48, op::QUERY_PROTOCOL_VERSION, v),
                    true,
                );
            }
            Step::Properties => {
                rig.inband(
                    DISK,
                    "PROPERTIES",
                    &vstor(64, op::QUERY_PROPERTIES, 0),
                    true,
                );
            }
            Step::End => {
                rig.inband(DISK, "END", &vstor(64, op::END_INITIALIZATION, 0), true);
            }
            Step::Scsi(n) => {
                let (cdb, dtl): (Vec<u8>, u32) = match n {
                    0 => (inquiry_cdb(None, 36), 36),
                    1 => (inquiry_cdb(Some(0x83), 20), 20),
                    2 => (vec![0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8),
                    3 => (read10_cdb(rng.below(64) as u32, 1), 512),
                    4 => (
                        {
                            let mut c = read10_cdb(1, 1);
                            c[0] = 0x2a;
                            c
                        },
                        512,
                    ),
                    5 => (vec![0; 6], 0),
                    6 => (vec![0x1a, 0, 0x3f, 0, 4, 0], 4),
                    _ => (read10_cdb(9, 2), 1024),
                };
                let pfn = rig.data_pfns[..2].to_vec();
                let v = vstor_srb([0, 0, 0], &cdb, dtl, u8::from(dtl > 0));
                if dtl == 0 {
                    rig.inband(DISK, "SRB", &v, true);
                } else {
                    rig.direct(DISK, "SRB", &[(dtl, 0x100, &pfn)], &v);
                }
            }
            Step::NetInit => {
                rig.inband(
                    NET,
                    "INIT",
                    &nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)]),
                    true,
                );
            }
            Step::NetConfig => {
                rig.inband(
                    NET,
                    "NDIS_CONFIG",
                    &nvsp(40, &[(0, 0x7d), (4, 0x5ea), (0xc, 0x4ec)]),
                    false,
                );
            }
            Step::NetRecv => {
                rig.inband(
                    NET,
                    "RECV_BUF",
                    &nvsp(40, &[(0, 0x65), (4, recv_handle), (8, 0x1981)]),
                    true,
                );
            }
            Step::NetSend => {
                rig.inband(
                    NET,
                    "SEND_BUF",
                    &nvsp(40, &[(0, 0x68), (4, send_handle)]),
                    true,
                );
            }
            Step::Rndis(n) => {
                let m = match n {
                    0 => rndis(2, 1, &[1, 0, 0x4000]),
                    1 => rndis_query(2, OID_SUPPORTED, 0x100),
                    2 => rndis_query(3, OID_CUR_MAC, 6),
                    3 => rndis(5, 4, &[OID_FILTER, 4, 0x14, 0, 0x0d]),
                    _ => rndis(8, 5, &[]),
                };
                rig.rndis_send("RNDIS", &m);
            }
            Step::HeartbeatReply => {
                // A reply nobody asked for, with a sequence of the guest's choosing.
                hb_ids += 1;
                let header = IcHeader::request(ic::heartbeat::MESSAGE_TYPE, 16, 7).reply(16, 0);
                let mut payload = vec![0u8; 16];
                payload[..8].copy_from_slice(&(hb_ids * 2).to_le_bytes());
                let p = ic::write_packet(&header, &payload).unwrap();
                rig.guest_write(HB, 6, 1, 0, 2, &pipe_packet(&p));
            }
            Step::Garbage => {
                let relid = [HB, TS, SD, KVP, DISK, NET][rng.below(6)];
                let len = rng.below(120);
                let payload: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                let ty = [6u16, 7, 9, 0xb, 0, 8][rng.below(6)];
                // flags 0 and id 0: the host must not answer a packet that asked for nothing.
                let chan = rig.chans.get_mut(&relid).unwrap();
                let ok = chan.send.write_packet(&mut rig.mem, ty, 0, 0, &payload);
                chan.written += u64::from(ok);
            }
            Step::Pump => rig.pump(),
            Step::Tick => rig.tick(100 + 300 * u64::from(round % 2)),
        }
    }
    // Let everything settle: the engine, the probes and the guest's completions of transfer packets.
    for _ in 0..4 {
        rig.tick(500);
    }

    // The invariants that hold in every order.
    for (relid, chan) in &rig.chans {
        assert!(
            chan.lib.faults.is_empty(),
            "seed {seed:#x}, channel {relid}: {:?}",
            chan.lib.faults
        );
        assert!(chan.lib.completed.len() as u64 <= chan.lib.requests);
    }
    for relid in [DISK, NET] {
        rig.assert_probe_accounting(relid);
    }
    let stor = *rig.storvsc_stats.lock().unwrap();
    assert_eq!(
        stor.replies() + stor.dropped(),
        stor.packets,
        "seed {seed:#x}: {stor:?}"
    );
    let net = *rig.net_stats.lock().unwrap();
    assert_eq!(net.accounted(), net.packets, "seed {seed:#x}: {net:?}");
    let backend = counts.lock().unwrap();
    assert_eq!(
        (backend.writes, backend.flushes),
        (0, 0),
        "seed {seed:#x}: the disk was written"
    );
    let engine = rig.engine_report();
    assert_eq!(engine.send_failed, 0);
    (
        stor.replies() + net.replies(),
        stor.dropped() + net.dropped(),
    )
}

// ---- the mutation checks ---------------------------------------------------------------------------------------------

/// Runs `body`, which must fail; the panic message must contain `needle`.
fn must_fail(needle: &str, body: impl FnOnce()) {
    let result = catch_unwind(AssertUnwindSafe(body));
    let Err(payload) = result else {
        panic!("the mutant passed: the model cannot tell it from the real code");
    };
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default();
    assert!(
        message.contains(needle),
        "the mutant failed, but for another reason: {message}"
    );
}

#[test]
fn mutation_dropping_the_completion_type_in_storvsc_hangs_the_guest_handshake() {
    must_fail("never completed", || {
        let _ = windows_session(&Opts {
            drop_completion_type: true,
            ..Opts::default()
        });
    });
}

#[test]
fn mutation_a_ceiling_off_by_one_either_way_is_caught_by_the_version_walk() {
    // One entry too high: 6.0 is accepted, the guest negotiates a version the profile means to refuse.
    must_fail("the walker reaches the ceiling", || {
        let _ = windows_session(&Opts {
            ceiling: Some((6, 0)),
            ..Opts::default()
        });
    });
    // One entry too low: 5.2 is the newest accepted.
    must_fail("the walker reaches the ceiling", || {
        let _ = windows_session(&Opts {
            ceiling: Some((5, 2)),
            ..Opts::default()
        });
    });
}

#[test]
fn mutation_without_the_engine_no_heartbeat_is_ever_sent() {
    must_fail("heartbeats in", || {
        let (rig, _) = windows_session(&Opts {
            no_engine: true,
            ..Opts::default()
        });
        rig.assert_heartbeat_cadence();
    });
}

#[test]
fn a_guest_that_stops_answering_heartbeats_is_declared_unresponsive_then_recovered() {
    // The control of the heartbeat check: a silent guest ends Unresponsive, so the Responsive of the main scenario means
    // something.
    let counts = Arc::new(Mutex::new(Counts::default()));
    let mut rig = Rig::new(
        &windows_config(&counts),
        &Opts {
            answer_heartbeats: false,
            ..Opts::default()
        },
    );
    rig.windows_boot();
    rig.tick(500);
    rig.run_for(6_000);
    assert_eq!(
        rig.engine_report().guest_state,
        Some(GuestState::Unresponsive)
    );
    assert!(rig.engine_report().stats.heartbeat_misses >= 3);
    rig.opts.answer_heartbeats = true;
    // The next request is answered: the engine recovers.
    rig.run_for(3_000);
    let engine = rig.engine_report();
    assert_eq!(engine.guest_state, Some(GuestState::Responsive));
    assert!(
        engine.log.iter().any(|l| l.starts_with("guest Recovered")),
        "{:?}",
        engine.log
    );
}
