//! Tests of `NetProfile::WindowsShaped` against a scripted model of the Windows guest's probe, and of the unchanged
//! default. The model is built from `docs/ghidra-netvsc-findings.md` (read from a decompile; **no Windows guest has
//! run**), so a pass says the responder meets that reading, not that a Windows guest links up. Only the public API is
//! used; the packet builders are the test's own.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

use std::collections::{BTreeMap, BTreeSet};

use hypervkit_mem::GuestMemory;
use hypervkit_netvsp::{
    MAC, NetProfile, NetVspResponder, RNDIS_MAX_PACKETS, STATUS_BUFFER_TOO_SHORT,
    STATUS_NOT_SUPPORTED,
};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::SparseMemory;
use hypervkit_vmbus_protocol::packet::Packet;

const RECV_HANDLE: u32 = 0xe1e11;
const RECV_PFN0: u64 = 0x2000;
const SEND_HANDLE: u32 = 0x5e0d;
const REQ_PFN: u64 = 0x100;
/// The receive-buffer id a Windows guest registers (`docs/ghidra-netvsc-findings.md` B1).
const WINDOWS_BUF_ID: u16 = 0x1981;

const OID_LIST: u32 = 0x0001_0101;
const OID_FRAME_SIZE: u32 = 0x0001_0106;
const OID_LINK_SPEED: u32 = 0x0001_0107;
const OID_FILTER: u32 = 0x0001_010e;
const OID_MEDIA: u32 = 0x0001_0114;
const OID_PERM_MAC: u32 = 0x0101_0101;
const OID_CUR_MAC: u32 = 0x0101_0102;
const OID_MCAST: u32 = 0x0101_0103;
const OID_OFFLOAD: u32 = 0xfc01_020d;
/// The five OIDs the guest fails initialisation without (section 3.1 step 5), plus the current address.
const REQUIRED: [u32; 5] = [
    OID_LINK_SPEED,
    OID_MEDIA,
    OID_CUR_MAC,
    OID_PERM_MAC,
    // Not required by the guest's own probe but by its first set: without it no frame ever arrives.
    OID_FILTER,
];

fn packet(kind: u16, txid: u64, payload: &[u8]) -> Packet {
    let padded = payload.len().div_ceil(8) * 8;
    let mut bytes = vec![0u8; 16 + padded];
    bytes[0..2].copy_from_slice(&kind.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
    bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..16].copy_from_slice(&txid.to_le_bytes());
    bytes[16..16 + payload.len()].copy_from_slice(payload);
    Packet::from_bytes(0, bytes).unwrap()
}

/// An NVSP message of `len` bytes with the given words.
fn nvsp(len: usize, words: &[(usize, u32)]) -> Vec<u8> {
    let mut p = vec![0u8; len];
    for &(at, v) in words {
        p[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    p
}

/// A type-9 packet: ranges are `(len, offset, pfns)`, then the NVSP message at the data offset.
fn gpa_direct(txid: u64, ranges: &[(u32, u32, &[u64])], nvsp: &[u8]) -> Packet {
    let mut body = vec![0u8; 8];
    body[4..8].copy_from_slice(&(ranges.len() as u32).to_le_bytes());
    for (len, off, pfns) in ranges {
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&off.to_le_bytes());
        for pfn in *pfns {
            body.extend_from_slice(&pfn.to_le_bytes());
        }
    }
    let data_offset = 16 + body.len();
    body.extend_from_slice(nvsp);
    let padded = body.len().div_ceil(8) * 8;
    let mut bytes = vec![0u8; 16 + padded];
    bytes[0..2].copy_from_slice(&9u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&u16::try_from(data_offset / 8).unwrap().to_le_bytes());
    bytes[4..6].copy_from_slice(&u16::try_from(2 + padded / 8).unwrap().to_le_bytes());
    bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..16].copy_from_slice(&txid.to_le_bytes());
    bytes[16..16 + body.len()].copy_from_slice(&body);
    Packet::from_bytes(0, bytes).unwrap()
}

fn w32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// A RNDIS request: type, length, request id, then `rest` words.
fn rndis_req(kind: u32, req_id: u32, rest: &[u32]) -> Vec<u8> {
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

/// A QUERY as the Windows guest builds it: a zero-filled info buffer of `buffer` bytes, no object header.
fn query(req_id: u32, oid: u32, buffer: usize) -> Vec<u8> {
    let mut m = rndis_req(4, req_id, &[oid, buffer as u32, 0x14, 0]);
    m.resize(m.len() + buffer, 0);
    let l = m.len() as u32;
    m[4..8].copy_from_slice(&l.to_le_bytes());
    m
}

fn set(req_id: u32, oid: u32, value: u32) -> Vec<u8> {
    rndis_req(5, req_id, &[oid, 4, 0x14, 0, value])
}

/// What a `QUERY_C` carried.
#[derive(Debug)]
struct QueryReply {
    status: u32,
    info: Vec<u8>,
}

struct World {
    mem: SparseMemory,
    table: BTreeMap<u32, Vec<u64>>,
    r: NetVspResponder,
    txid: u64,
}

impl World {
    /// A responder with `profile`; an 8-page receive buffer and a send buffer exist in guest memory but nothing is
    /// registered yet.
    fn bare(profile: NetProfile) -> Self {
        let mut mem = SparseMemory::new();
        let recv: Vec<u64> = (RECV_PFN0..RECV_PFN0 + 8).collect();
        for p in &recv {
            mem.map_page(*p);
        }
        for p in REQ_PFN..REQ_PFN + 2 {
            mem.map_page(p);
        }
        let mut table = BTreeMap::new();
        table.insert(RECV_HANDLE, recv);
        let send: Vec<u64> = (0x1_0000..0x1_0000 + 16).collect();
        for p in &send {
            mem.map_page(*p);
        }
        table.insert(SEND_HANDLE, send);
        Self {
            mem,
            table,
            r: NetVspResponder::new().with_profile(profile),
            txid: 100,
        }
    }

    /// As [`World::bare`], with a `RECV_BUF` of id `id` accepted.
    fn ready(profile: NetProfile, id: u16) -> Self {
        let mut w = Self::bare(profile);
        let reply = w.inband(&nvsp(
            40,
            &[(0, 0x65), (4, RECV_HANDLE), (8, u32::from(id))],
        ));
        assert_eq!(w32(&reply[0].payload, 4), 1, "RECV_BUF accepted");
        w
    }

    fn send(&mut self, p: &Packet) -> Vec<Reply> {
        let mut pm = ProbeMemory::new(&mut self.mem, &self.table);
        self.r.on_packet_with_memory(p, &mut pm)
    }

    /// One inband NVSP message with a completion requested; the replies.
    fn inband(&mut self, payload: &[u8]) -> Vec<Reply> {
        self.txid += 1;
        let p = packet(6, self.txid, payload);
        self.send(&p)
    }

    /// Sends the RNDIS bytes as a control packet. `Some(answer)` is the RNDIS message the responder wrote to the
    /// receive buffer (its transfer packet is completed by the guest here); `None` if the packet was only completed.
    fn exchange(&mut self, rndis: &[u8]) -> Option<Vec<u8>> {
        assert!(self.mem.write(REQ_PFN * 4096, rndis));
        self.txid += 1;
        let p = gpa_direct(
            self.txid,
            &[(rndis.len() as u32, 0, &[REQ_PFN])],
            &nvsp(40, &[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
        );
        let replies = self.send(&p);
        let completion = replies.last().expect("every control packet is completed");
        assert_eq!(completion.packet_type, 0xb, "{replies:?}");
        assert_eq!(&completion.payload[0..8], &[0x6c, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(completion.transaction_id, self.txid);
        match replies.len() {
            1 => None,
            2 => {
                let t = &replies[0];
                assert_eq!((t.packet_type, t.flags), (7, 1));
                let len = w32(&t.payload, 8) as usize;
                let off = w32(&t.payload, 12) as usize;
                let pfns = self.table[&RECV_HANDLE].clone();
                let mut out = Vec::new();
                for i in off..off + len {
                    let gpa = pfns[i / 4096] * 4096 + (i % 4096) as u64;
                    out.push(self.mem.read(gpa, 1).unwrap()[0]);
                }
                // The guest completes the transfer packet, freeing its section.
                let done = packet(0xb, t.transaction_id, &nvsp(8, &[(0, 0x6c), (4, 1)]));
                let _ = self.send(&done);
                Some(out)
            }
            n => panic!("{n} replies: {replies:?}"),
        }
    }

    /// A QUERY answered, parsed the way the guest's completion handler parses it.
    fn ask(&mut self, req_id: u32, oid: u32, buffer: usize) -> QueryReply {
        let m = self
            .exchange(&query(req_id, oid, buffer))
            .expect("a query is answered");
        parse_query_c(&m, req_id)
    }
}

/// The guest's checks of a `QUERY_C` (section 3.4): type, id, status, and the info bounds.
fn parse_query_c(m: &[u8], req_id: u32) -> QueryReply {
    assert_eq!(w32(m, 0), 0x8000_0004, "reply type");
    assert_eq!(w32(m, 4) as usize, m.len(), "reply length");
    assert_eq!(w32(m, 8), req_id);
    let status = w32(m, 0xc);
    let len = w32(m, 0x10) as usize;
    let off = w32(m, 0x14) as usize;
    let at = 8 + off;
    assert!(at + len <= m.len(), "info inside the message");
    QueryReply {
        status,
        info: m[at..at + len].to_vec(),
    }
}

fn u32s(b: &[u8]) -> Vec<u32> {
    b.chunks_exact(4).map(|c| w32(c, 0)).collect()
}

/// The Windows guest's probe (sections 1 and 3.1) as a model: every rule it enforces is checked, and the first
/// violation is returned. `list_filter` edits the supported list the guest sees (the host list), to model a host
/// that omits an OID. Returns the OIDs the guest asked for after the list, in order.
fn windows_probe(
    w: &mut World,
    list_filter: impl Fn(Vec<u32>) -> Vec<u32>,
) -> Result<Vec<u32>, String> {
    // NVSP: INIT 28 bytes {1, 6.1, 6.1}, a completion of at least 40 bytes with status 1 at 0xc.
    let r = w.inband(&nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)]));
    let init = r.first().ok_or("no INIT_COMPLETE")?;
    if init.payload.len() < 40 || w32(&init.payload, 0) != 2 || w32(&init.payload, 0xc) != 1 {
        return Err("INIT_COMPLETE refused".into());
    }
    // NDIS_CONFIG (MTU 0x5ea, caps 0x4ec) and NDIS_VER 6.70: neither is answered.
    if !w
        .inband(&nvsp(40, &[(0, 0x7d), (4, 0x5ea), (0xc, 0x4ec)]))
        .is_empty()
        || !w
            .inband(&nvsp(40, &[(0, 0x64), (4, 6), (8, 70)]))
            .is_empty()
    {
        return Err("NDIS_CONFIG or NDIS_VER was answered".into());
    }
    // RECV_BUF id 0x1981: status 1, a section count, end == offset + count * size, end within the buffer (16 MiB).
    let r = w.inband(&nvsp(
        40,
        &[(0, 0x65), (4, RECV_HANDLE), (8, u32::from(WINDOWS_BUF_ID))],
    ));
    let p = &r.first().ok_or("no RECV_BUF_COMPLETE")?.payload;
    let (offset, size, count, end) = (w32(p, 0xc), w32(p, 0x10), w32(p, 0x14), w32(p, 0x18));
    if w32(p, 0) != 0x66
        || w32(p, 4) != 1
        || count == 0
        || end != offset + count * size
        || end > 16 << 20
    {
        return Err("RECV_BUF_COMPLETE refused".into());
    }
    // SEND_BUF id 0: status 1, a non-zero section size within the buffer.
    let r = w.inband(&nvsp(40, &[(0, 0x68), (4, SEND_HANDLE)]));
    let p = &r.first().ok_or("no SEND_BUF_COMPLETE")?.payload;
    if w32(p, 0) != 0x69 || w32(p, 4) != 1 || w32(p, 8) == 0 || w32(p, 8) > 16 << 20 {
        return Err("SEND_BUF_COMPLETE refused".into());
    }
    // RNDIS INITIALIZE {2, 0x18, id, 1, 0, 0x4000}: status 0, flags & 5, medium 0.
    let m = w
        .exchange(&rndis_req(2, 1, &[1, 0, 0x4000]))
        .ok_or("no INITIALIZE_C")?;
    if w32(&m, 0) != 0x8000_0002
        || w32(&m, 0xc) != 0
        || w32(&m, 0x18) & 5 == 0
        || w32(&m, 0x1c) != 0
    {
        return Err("INITIALIZE_C refused".into());
    }
    // QUERY OID_GEN_SUPPORTED_LIST, the first query; the buffer size is the model's choice (not read).
    let m = w.exchange(&query(2, OID_LIST, 0x100)).ok_or("no list")?;
    let q = parse_query_c(&m, 2);
    if q.status != 0 {
        return Err(format!("supported list failed with {:#x}", q.status));
    }
    let list = list_filter(u32s(&q.info));
    // Step 5, in order: (oid, buffer, required).
    let steps: [(u32, usize, bool); 9] = [
        (0x0002_0216, 512, false),
        (0x0001_0202, 4, false),
        (OID_FRAME_SIZE, 4, false),
        (OID_LINK_SPEED, 4, true),
        (OID_MEDIA, 4, true),
        (0xfd01_0100, 16, false),
        (0x0101_0104, 4, false),
        (OID_CUR_MAC, 6, true),
        (OID_PERM_MAC, 6, true),
    ];
    let mut asked = Vec::new();
    let mut macs = Vec::new();
    for (i, (oid, buffer, required)) in steps.into_iter().enumerate() {
        if !list.contains(&oid) {
            if required {
                return Err(format!(
                    "required OID {oid:#x} missing from the supported list"
                ));
            }
            continue;
        }
        asked.push(oid);
        let req = 10 + i as u32;
        let q = w.ask(req, oid, buffer);
        if q.status != 0 {
            return Err(format!("listed OID {oid:#x} failed with {:#x}", q.status));
        }
        if q.info.len() > buffer {
            return Err(format!(
                "OID {oid:#x}: {} bytes into a buffer of {buffer}",
                q.info.len()
            ));
        }
        match oid {
            OID_LINK_SPEED if w32(&q.info, 0) == 0 => return Err("link speed 0".into()),
            OID_MEDIA if w32(&q.info, 0) != 0 => return Err("media not connected".into()),
            OID_CUR_MAC | OID_PERM_MAC => macs.push(q.info.clone()),
            _ => {}
        }
    }
    if macs.len() != 2 || macs[0] != macs[1] || macs[0] != MAC {
        return Err("the two addresses differ".into());
    }
    // Interface up: SET packet filter 0x0d, only if listed, status 0.
    if !list.contains(&OID_FILTER) {
        return Err(
            "packet filter missing from the supported list: no frame could ever arrive".into(),
        );
    }
    let m = w.exchange(&set(30, OID_FILTER, 0x0d)).ok_or("no SET_C")?;
    if w32(&m, 0) != 0x8000_0005 || w32(&m, 0xc) != 0 {
        return Err("SET packet filter failed".into());
    }
    // Idle keepalive.
    let m = w
        .exchange(&rndis_req(8, 31, &[]))
        .ok_or("keepalive unanswered: the adapter would be reset")?;
    if w32(&m, 0) != 0x8000_0008 || w32(&m, 0xc) != 0 {
        return Err("keepalive answered wrongly".into());
    }
    Ok(asked)
}

#[test]
fn windows_probe_replay_links_up_and_never_sees_not_supported() {
    let mut w = World::bare(NetProfile::WindowsShaped);
    let asked = windows_probe(&mut w, |l| l).expect("the scripted Windows probe passes");
    // The optional OIDs the responder does not list are skipped; the required ones were asked in the guest's order.
    assert_eq!(
        asked,
        [
            OID_FRAME_SIZE,
            OID_LINK_SPEED,
            OID_MEDIA,
            OID_CUR_MAC,
            OID_PERM_MAC
        ]
    );
    let s = w.r.stats();
    assert_eq!(s.accounted(), s.packets);
    assert_eq!(s.rndis_keepalive, 1);
    assert_eq!(s.last_set_oid, OID_FILTER);
    // The receive buffer id of the guest is echoed as the set id of every transfer packet.
    assert_eq!(s.recv_buf, 1);
}

#[test]
fn the_probe_model_fails_when_a_required_oid_is_missing() {
    // Each required OID, removed from the list the guest sees, ends the probe (this documents the guest's rule).
    for missing in REQUIRED {
        let mut w = World::bare(NetProfile::WindowsShaped);
        let err = windows_probe(&mut w, |l| {
            l.into_iter().filter(|o| *o != missing).collect()
        })
        .expect_err("a required OID is missing");
        assert!(
            err.contains(&format!("{missing:#x}")) || err.contains("packet filter"),
            "{missing:#x}: {err}"
        );
    }
    // A responder without the profile never answers the supported list: the guest's first query fails.
    let mut w = World::bare(NetProfile::LinuxObserved);
    let err = windows_probe(&mut w, |l| l).expect_err("the Linux-observed profile has no list");
    assert!(err.contains("supported list failed"), "{err}");
    assert!(err.contains(&format!("{STATUS_NOT_SUPPORTED:#x}")), "{err}");
}

#[test]
fn every_listed_oid_is_answered_within_the_caller_buffer() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    let list = u32s(&w.ask(1, OID_LIST, 0x100).info);
    for oid in REQUIRED.into_iter().chain([OID_FRAME_SIZE, OID_MCAST]) {
        assert!(list.contains(&oid), "{oid:#x} listed");
    }
    // The list names nothing the guest was told to be left out of, and no duplicate.
    for left_out in [
        0x0001_0203,
        0x0001_021b,
        0xfd01_0100,
        0xfa01_0101,
        0xfc01_020b,
        0xfc01_020c,
        OID_OFFLOAD,
    ] {
        assert!(!list.contains(&left_out), "{left_out:#x} left out");
    }
    let mut sorted = list.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), list.len(), "no duplicates");
    for (i, oid) in list.iter().enumerate() {
        let req = 100 + i as u32;
        // With a generous buffer the answer succeeds and says how big it needs to be.
        let q = w.ask(req, *oid, 0x40);
        assert_eq!(q.status, 0, "{oid:#x} is listed so it is answered");
        assert_ne!(q.status, STATUS_NOT_SUPPORTED);
        let need = q.info.len();
        // Exactly that buffer works; one byte less is refused with no info (the guest would reject the longer answer).
        let q = w.ask(req, *oid, need);
        assert_eq!(
            (q.status, q.info.len()),
            (0, need),
            "{oid:#x} fits its own size"
        );
        if need > 0 {
            let q = w.ask(req, *oid, need - 1);
            assert_eq!(q.status, STATUS_BUFFER_TOO_SHORT, "{oid:#x}");
            assert!(q.info.is_empty(), "{oid:#x}");
        }
    }
    // The list itself, whose size is 4 bytes a member.
    let n = list.len() * 4;
    assert_eq!(w.ask(2, OID_LIST, n).info.len(), n);
    assert_eq!(w.ask(2, OID_LIST, n - 1).status, STATUS_BUFFER_TOO_SHORT);
}

#[test]
fn the_current_address_equals_the_permanent_address() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    let cur = w.ask(1, OID_CUR_MAC, 6);
    let perm = w.ask(2, OID_PERM_MAC, 6);
    assert_eq!((cur.status, perm.status), (0, 0));
    assert_eq!(cur.info, perm.info);
    assert_eq!(cur.info, MAC);
}

#[test]
fn the_offload_query_with_a_zero_filled_buffer_fits_the_guests_buffer() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    let q = w.ask(3, OID_OFFLOAD, 0xdc);
    assert_eq!(q.status, 0);
    assert!(q.info.len() <= 0xdc);
    assert_eq!(
        q.info[0], 0xa7,
        "an NDIS object header the guest then overwrites"
    );
    assert!(q.info[4..].iter().all(|b| *b == 0), "no offload");
}

#[test]
fn keepalive_is_answered_with_the_completion_type_and_success() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    for req in [0x77u32, 0x77] {
        let m = w.exchange(&rndis_req(8, req, &[])).expect("answered");
        assert_eq!(
            m,
            [
                0x08, 0, 0, 0x80, 0x10, 0, 0, 0, req as u8, 0, 0, 0, 0, 0, 0, 0
            ]
        );
    }
    assert_eq!(w.r.stats().rndis_keepalive, 2);
    // A keepalive that carries extra bytes is the same request.
    let mut long = rndis_req(8, 5, &[0, 0]);
    long.truncate(20);
    assert!(w.exchange(&long).is_some());
}

#[test]
fn set_multicast_list_and_packet_filter_succeed_and_other_sets_do_not() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    for (oid, status) in [
        (OID_MCAST, 0),
        (OID_FILTER, 0),
        (0xfc01_020c, 0),
        (0x1234, STATUS_NOT_SUPPORTED),
    ] {
        let m = w.exchange(&set(9, oid, 0)).unwrap();
        assert_eq!((w32(&m, 0), w32(&m, 4), w32(&m, 8)), (0x8000_0005, 0x10, 9));
        assert_eq!(w32(&m, 0xc), status, "{oid:#x}");
    }
}

#[test]
fn reset_and_direct_oid_requests_are_answered_with_documented_types() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    // RESET (12 bytes): RESET_C {0x80000006, 0x10, status 0, addressing-reset 0}; the layout is inferred.
    let m = w.exchange(&rndis_req(6, 0, &[])).unwrap();
    assert_eq!(m, [6, 0, 0, 0x80, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    // Type 9 has the layout of QUERY and is answered with the layout of QUERY_C under 0x80000009.
    let mut q = query(4, OID_PERM_MAC, 6);
    q[0..4].copy_from_slice(&9u32.to_le_bytes());
    let m = w.exchange(&q).unwrap();
    assert_eq!(w32(&m, 0), 0x8000_0009);
    let mut as_query = m.clone();
    as_query[0..4].copy_from_slice(&0x8000_0004u32.to_le_bytes());
    let r = parse_query_c(&as_query, 4);
    assert_eq!((r.status, r.info), (0, MAC.to_vec()));
    // An unlisted OID through type 9 is refused the same way a query is.
    let mut q = query(5, 0xdead_beef, 4);
    q[0..4].copy_from_slice(&9u32.to_le_bytes());
    let m = w.exchange(&q).unwrap();
    assert_eq!(
        (w32(&m, 0), w32(&m, 0xc)),
        (0x8000_0009, STATUS_NOT_SUPPORTED)
    );
}

#[test]
fn initialize_c_reports_one_packet_per_message_and_leaves_max_mdl_chain_unset() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    let m = w.exchange(&rndis_req(2, 1, &[1, 0, 0x4000])).unwrap();
    assert_eq!(w32(&m, 0x20), 1, "max packets per message");
    assert_eq!(w32(&m, 0x18) & 5, 1, "device flags");
    // The NVSP INIT_COMPLETE keeps max_mdl_chain_length 0: no source gives a value (M5).
    let r = w.inband(&nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)]));
    assert_eq!(w32(&r[0].payload, 8), 0);
}

#[test]
fn buffer_ids_other_than_0xcafe_are_accepted_and_echoed() {
    for profile in [NetProfile::LinuxObserved, NetProfile::WindowsShaped] {
        let mut w = World::ready(profile, WINDOWS_BUF_ID);
        w.exchange(&query(1, OID_FRAME_SIZE, 4)).unwrap();
        // The transfer packet carries the guest's own id.
        w.mem.write(REQ_PFN * 4096, &query(2, OID_FRAME_SIZE, 4));
        let p = gpa_direct(
            900,
            &[(query(2, OID_FRAME_SIZE, 4).len() as u32, 0, &[REQ_PFN])],
            &nvsp(40, &[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
        );
        let replies = w.send(&p);
        assert_eq!(
            &replies[0].payload[0..2],
            &WINDOWS_BUF_ID.to_le_bytes(),
            "{profile:?}"
        );
    }
}

#[test]
fn recv_buf_complete_end_offset_is_offset_plus_count_times_size() {
    for profile in [NetProfile::LinuxObserved, NetProfile::WindowsShaped] {
        let mut w = World::bare(profile);
        let r = w.inband(&nvsp(40, &[(0, 0x65), (4, RECV_HANDLE), (8, 0x1981)]));
        let p = &r[0].payload;
        assert_eq!(
            w32(p, 0x18),
            w32(p, 0xc) + w32(p, 0x14) * w32(p, 0x10),
            "{profile:?}"
        );
        assert_ne!(w32(p, 0x14), 0);
    }
}

#[test]
fn nvsp_versions_below_6_1_are_still_refused_under_both_profiles() {
    // The six rows of the guest's list, one INIT each (min = max): only 6.1 is accepted. Serving an older version
    // honestly needs facts the doc does not give, so the responder keeps refusing (the guest tries the next row).
    for profile in [NetProfile::LinuxObserved, NetProfile::WindowsShaped] {
        let mut w = World::bare(profile);
        for v in [0x60001u32, 0x60000, 0x50000, 0x40000, 0x30002, 2] {
            let r = w.inband(&nvsp(28, &[(0, 1), (4, v), (8, v)]));
            let want = u32::from(v == 0x60001);
            assert_eq!(w32(&r[0].payload, 0xc), want, "{profile:?} {v:#x}");
            assert_eq!(w32(&r[0].payload, 4), if want == 1 { v } else { 0 });
        }
    }
}

#[test]
fn the_default_profile_keeps_the_linux_observed_bytes() {
    assert_eq!(NetProfile::default(), NetProfile::LinuxObserved);
    assert_eq!(NetVspResponder::new().profile(), NetProfile::LinuxObserved);
    let mut w = World::ready(NetProfile::LinuxObserved, 0xcafe);
    // Windows-only queries are not answered; a zero-length buffer is no reason to refuse a Linux answer.
    for oid in [OID_LIST, OID_CUR_MAC, OID_MCAST, OID_FILTER] {
        let q = w.ask(1, oid, 0);
        assert_eq!(
            (q.status, q.info.len()),
            (STATUS_NOT_SUPPORTED, 0),
            "{oid:#x}"
        );
    }
    let q = w.ask(2, OID_PERM_MAC, 0);
    assert_eq!(
        (q.status, q.info),
        (0, MAC.to_vec()),
        "no buffer rule on the Linux profile"
    );
    // SET of the multicast list is refused as before.
    assert_eq!(
        w32(&w.exchange(&set(3, OID_MCAST, 0)).unwrap(), 0xc),
        STATUS_NOT_SUPPORTED
    );
    // KEEPALIVE, RESET and type 9 only get the guest's packet completed.
    for kind in [8u32, 6, 9] {
        assert!(
            w.exchange(&rndis_req(kind, 4, &[OID_PERM_MAC, 6, 0x14, 0]))
                .is_none(),
            "type {kind}"
        );
    }
    assert_eq!(w.r.stats().rndis_keepalive, 0);
    let m = w.exchange(&rndis_req(2, 1, &[1, 0, 0x4000])).unwrap();
    assert_eq!(w32(&m, 0x20), RNDIS_MAX_PACKETS);
}

#[test]
fn hostile_queries_never_panic_and_never_overrun_the_buffer() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    // A declared buffer of 4 GiB - 1 in a message that holds none of it.
    let mut m = rndis_req(4, 1, &[OID_PERM_MAC, u32::MAX, 0x14, 0]);
    let q = parse_query_c(&w.exchange(&m).unwrap(), 1);
    assert_eq!((q.status, q.info), (0, MAC.to_vec()));
    // An info offset far outside the message, for the offload query that reads it.
    m = rndis_req(4, 2, &[OID_OFFLOAD, 0xdc, u32::MAX, 0]);
    let q = parse_query_c(&w.exchange(&m).unwrap(), 2);
    assert_eq!(q.status, 0);
    assert!(q.info.len() <= 0xdc);
    // A zero buffer for everything answerable: every answer is refused or empty, none overruns.
    for oid in [
        OID_LIST,
        OID_FRAME_SIZE,
        OID_LINK_SPEED,
        OID_MEDIA,
        OID_PERM_MAC,
        OID_CUR_MAC,
        OID_FILTER,
        OID_OFFLOAD,
    ] {
        let q = w.ask(3, oid, 0);
        assert_eq!(
            (q.status, q.info.len()),
            (STATUS_BUFFER_TOO_SHORT, 0),
            "{oid:#x}"
        );
    }
    // Every prefix of a query, and of the other requests, down to nothing.
    for kind in [2u32, 3, 4, 5, 6, 8, 9, 0x77] {
        let full = if kind == 4 || kind == 9 {
            let mut q = query(1, OID_PERM_MAC, 6);
            q[0..4].copy_from_slice(&kind.to_le_bytes());
            q
        } else {
            rndis_req(kind, 1, &[OID_FILTER, 4, 0x14, 0, 1])
        };
        for len in 0..=full.len() {
            let mut cut = full[..len].to_vec();
            // The header's own length is kept, so the message claims more than it holds.
            if len >= 8 {
                cut[4..8].copy_from_slice(&(full.len() as u32).to_le_bytes());
            }
            let _ = w.exchange_loose(&cut);
        }
    }
    let s = w.r.stats();
    assert_eq!(s.accounted(), s.packets);
}

impl World {
    /// As [`World::exchange`] for input that may be refused: the packet is completed or dropped, never a panic.
    fn exchange_loose(&mut self, rndis: &[u8]) -> Vec<Reply> {
        if rndis.is_empty() {
            return Vec::new();
        }
        assert!(self.mem.write(REQ_PFN * 4096, rndis));
        self.txid += 1;
        let p = gpa_direct(
            self.txid,
            &[(rndis.len() as u32, 0, &[REQ_PFN])],
            &nvsp(40, &[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]),
        );
        let replies = self.send(&p);
        // Free every section the answer took.
        for t in replies.iter().filter(|r| r.packet_type == 7) {
            let done = packet(0xb, t.transaction_id, &nvsp(8, &[(0, 0x6c), (4, 1)]));
            let _ = self.send(&done);
        }
        replies
    }
}

#[test]
fn short_nvsp_messages_are_dropped_not_answered() {
    let mut w = World::bare(NetProfile::WindowsShaped);
    for len in 0..12usize {
        for kind in [1u32, 0x65, 0x68, 0x6b, 0x7d, 0x64] {
            let mut p = vec![0u8; len];
            if len >= 4 {
                p[0..4].copy_from_slice(&kind.to_le_bytes());
            }
            let _ = w.inband(&p);
        }
    }
    let s = w.r.stats();
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn seeded_fuzz_of_the_windows_profile_never_panics_and_keeps_the_accounting() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let oids = [
        OID_LIST,
        OID_FRAME_SIZE,
        OID_LINK_SPEED,
        OID_FILTER,
        OID_MEDIA,
        OID_PERM_MAC,
        OID_CUR_MAC,
        OID_MCAST,
        OID_OFFLOAD,
        0,
        u32::MAX,
    ];
    let kinds = [2u32, 3, 4, 5, 6, 7, 8, 9, 0x8000_0004, 0, u32::MAX];
    let mut answered = 0usize;
    for _ in 0..3000 {
        let kind = kinds[(next() % kinds.len() as u64) as usize];
        let oid = oids[(next() % oids.len() as u64) as usize];
        let buffer = [0u32, 1, 4, 6, 0x100, 0xdc, u32::MAX][(next() % 7) as usize];
        let mut m = rndis_req(kind, next() as u32, &[oid, buffer, next() as u32 % 0x40, 0]);
        // Random tail bytes, and a length field that is right, short or long.
        let extra = (next() % 40) as usize;
        for _ in 0..extra {
            m.push(next() as u8);
        }
        match next() % 4 {
            0 => {}
            1 => m.truncate((next() % m.len() as u64) as usize),
            2 => {
                let l = next() as u32;
                m[4..8].copy_from_slice(&l.to_le_bytes());
            }
            _ => {
                let l = m.len() as u32;
                m[4..8].copy_from_slice(&l.to_le_bytes());
            }
        }
        let replies = w.exchange_loose(&m);
        answered += usize::from(replies.len() == 2);
    }
    assert!(
        answered > 100,
        "the structured part reaches answers ({answered})"
    );
    let s = w.r.stats();
    assert_eq!(s.accounted(), s.packets);
    assert_eq!(
        w.r.sections_in_flight(),
        0,
        "every answer section was freed again"
    );
}

// ---- Completion packets, the completion-requested gate and the size guard (docs/ghidra-vmbkmcl-findings.md) ----

/// A guest packet like [`packet`] with explicit descriptor flags.
fn packet_flags(kind: u16, txid: u64, flags: u16, payload: &[u8]) -> Packet {
    let mut p = packet(kind, txid, payload);
    p.flags = flags;
    p.bytes[6..8].copy_from_slice(&flags.to_le_bytes());
    p
}

/// A model of the receive side of the Windows guest's `VMBus` library (`FUN_140005dd0`, from a decompile; **not** a
/// Windows guest): only a type `0xb` packet whose id (low 32 bits) is pending completes a request; types 6, 7 and 9
/// go to the unsolicited-packet callback; a completion of an id that is not pending, a type outside {6, 7, 9, 0xb} and
/// a payload above `max` are faults.
#[derive(Debug)]
struct GuestLib {
    max: usize,
    next_id: u32,
    pending: BTreeSet<u32>,
    completed: Vec<(u32, Vec<u8>)>,
    callback: Vec<(u16, u64)>,
    faults: Vec<String>,
}

impl GuestLib {
    fn new(max: usize) -> Self {
        Self {
            max,
            next_id: 0,
            pending: BTreeSet::new(),
            completed: Vec::new(),
            callback: Vec::new(),
            faults: Vec::new(),
        }
    }

    /// A synchronous request: a small non-zero id, flags 1.
    fn request(&mut self, payload: &[u8]) -> Packet {
        self.next_id += 1;
        self.pending.insert(self.next_id);
        packet(6, u64::from(self.next_id), payload)
    }

    fn receive(&mut self, reply: &Reply) {
        if reply.payload.len().div_ceil(8) * 8 > self.max {
            self.faults.push("payload above the maximum".into());
            return;
        }
        match reply.packet_type {
            0xb => {
                let id = reply.transaction_id as u32;
                if self.pending.remove(&id) {
                    self.completed.push((id, reply.payload.clone()));
                } else {
                    self.faults
                        .push(format!("completion of id {id}, not pending"));
                }
            }
            6 | 7 | 9 => self
                .callback
                .push((reply.packet_type, reply.transaction_id)),
            other => self.faults.push(format!("type {other}")),
        }
    }
}

/// The NVSP handshake of the Windows guest through the model: `INIT`, then `RECV_BUF` and `SEND_BUF`; each must complete.
fn nvsp_handshake(w: &mut World) -> Result<GuestLib, String> {
    let mut g = GuestLib::new(0x8008);
    let steps = [
        ("INIT", nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)])),
        (
            "RECV_BUF",
            nvsp(
                40,
                &[(0, 0x65), (4, RECV_HANDLE), (8, u32::from(WINDOWS_BUF_ID))],
            ),
        ),
        ("SEND_BUF", nvsp(40, &[(0, 0x68), (4, SEND_HANDLE)])),
    ];
    for (name, payload) in steps {
        let p = g.request(&payload);
        for r in w.send(&p) {
            g.receive(&r);
        }
        if let Some(f) = g.faults.first() {
            return Err(format!("{name}: {f}"));
        }
        if !g.pending.is_empty() {
            return Err(format!("{name}: never completed"));
        }
    }
    Ok(g)
}

#[test]
fn the_nvsp_handshake_completes_through_the_guest_model_under_both_profiles() {
    // The responder always answered with type 0xb, so this passes under both profiles: the difference is the gate.
    for profile in [NetProfile::LinuxObserved, NetProfile::WindowsShaped] {
        let mut w = World::bare(profile);
        let g = nvsp_handshake(&mut w).expect("completes");
        assert_eq!(g.completed.len(), 3);
        assert!(g.faults.is_empty() && g.callback.is_empty());
        for (_, payload) in &g.completed {
            assert_eq!(payload.len(), 40);
        }
    }
}

#[test]
fn an_init_nobody_waits_for_faults_the_guest_under_linux_and_is_not_answered_under_windows() {
    // INIT with no completion flag (id 0): the Linux responder replies, which the guest library treats as a
    // completion of an id that is not pending (a protocol fault); the Windows profile sends nothing.
    let init = nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)]);
    for (flags, txid) in [(0u16, 0u64), (0, 5), (1, 0), (0xfffe, 7)] {
        let mut linux = World::bare(NetProfile::LinuxObserved);
        let mut g = GuestLib::new(0x8008);
        for r in linux.send(&packet_flags(6, txid, flags, &init)) {
            g.receive(&r);
        }
        // Nothing was pending, so the Linux reply is a completion of an id that is not pending.
        assert_eq!(g.faults.len(), 1, "flags {flags:#x} txid {txid}");
        let mut win = World::bare(NetProfile::WindowsShaped);
        let out = win.send(&packet_flags(6, txid, flags, &init));
        assert!(out.is_empty(), "flags {flags:#x} txid {txid}");
        let s = win.r.stats();
        assert_eq!((s.dropped_no_completion, s.init_accepted), (1, 0));
        assert_eq!(s.last_init_range, (0, 0), "no state was taken from it");
        assert_eq!(s.accounted(), s.packets);
    }
}

#[test]
fn recv_buf_and_send_buf_without_a_completion_change_no_state_under_windows() {
    let mut w = World::bare(NetProfile::WindowsShaped);
    let recv = nvsp(40, &[(0, 0x65), (4, RECV_HANDLE), (8, 1)]);
    let send = nvsp(40, &[(0, 0x68), (4, SEND_HANDLE)]);
    assert_eq!(w.send(&packet_flags(6, 3, 0, &recv)), []);
    assert_eq!(w.send(&packet_flags(6, 0, 1, &send)), []);
    assert_eq!((w.r.recv_gpadl(), w.r.send_gpadl()), (None, None));
    let s = w.r.stats();
    assert_eq!((s.dropped_no_completion, s.recv_buf, s.send_buf), (2, 0, 0));
    // With the flag and an id they are answered and take effect.
    assert_eq!(w.send(&packet_flags(6, 3, 1, &recv)).len(), 1);
    assert_eq!(w.send(&packet_flags(6, 4, 1, &send)).len(), 1);
    assert_eq!(
        (w.r.recv_gpadl(), w.r.send_gpadl()),
        (Some(RECV_HANDLE), Some(SEND_HANDLE))
    );
    // Linux: the same packets without the flag are answered, as before.
    let mut l = World::bare(NetProfile::LinuxObserved);
    assert_eq!(l.send(&packet_flags(6, 0, 0, &recv)).len(), 1);
    assert_eq!(l.r.stats().dropped_no_completion, 0);
}

#[test]
fn a_control_packet_with_id_zero_gets_no_completion_under_windows_but_host_packets_stay_type_7() {
    let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
    let rndis = query(1, OID_MEDIA, 4);
    assert!(w.mem.write(REQ_PFN * 4096, &rndis));
    let ctl = nvsp(40, &[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]);
    let mut packet0 = gpa_direct(0, &[(rndis.len() as u32, 0, &[REQ_PFN])], &ctl);
    // A type-9 packet with flag bit 0 set and id 0: the answer is still published (type 7, host-initiated), but there
    // is no type 0xb completion.
    let out = w.send(&packet0);
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].packet_type, out[0].flags), (7, 1));
    let done = packet(0xb, out[0].transaction_id, &nvsp(8, &[(0, 0x6c), (4, 1)]));
    let _ = w.send(&done);
    // Flag clear and an id: the same.
    packet0.flags = 0;
    packet0.bytes[6..8].copy_from_slice(&0u16.to_le_bytes());
    packet0.transaction_id = 9;
    packet0.bytes[8..16].copy_from_slice(&9u64.to_le_bytes());
    let out = w.send(&packet0);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].packet_type, 7);
    let _ = w.send(&packet(
        0xb,
        out[0].transaction_id,
        &nvsp(8, &[(0, 0x6c), (4, 1)]),
    ));
    let s = w.r.stats();
    assert_eq!(s.rndis_answered, 2, "answered, with no type 0xb completion");
    assert_eq!(s.accounted(), s.packets);
}

#[test]
fn the_scripted_windows_probe_fails_under_linux_observed() {
    // The whole probe (INIT through KEEPALIVE) completes under the Windows profile (the first test of this file) and
    // is refused at the first missing piece under the Linux one.
    let mut w = World::bare(NetProfile::LinuxObserved);
    assert!(windows_probe(&mut w, |l| l).is_err());
    let mut w = World::bare(NetProfile::WindowsShaped);
    assert!(windows_probe(&mut w, |l| l).is_ok());
}

#[test]
fn a_host_packet_above_the_maximum_is_refused_and_counted_under_windows_only() {
    // The unconfirmed default (0x8008) is far above every packet the responder builds.
    assert_eq!(hypervkit_netvsp::NETVSC_MAX_PACKET_UNCONFIRMED, 0x8008);
    let init = nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)]);
    let mut w = World::bare(NetProfile::WindowsShaped);
    assert_eq!(w.send(&packet(6, 1, &init)).len(), 1);
    assert_eq!(w.r.stats().refused_oversize, 0);
    // With the limit pulled under the 40-byte reply, the completion is refused (not sent) and counted.
    for limit in [0usize, 8, 32, 39] {
        let mut w = World::bare(NetProfile::WindowsShaped);
        w.r = NetVspResponder::new()
            .with_profile(NetProfile::WindowsShaped)
            .with_max_packet_len(limit);
        assert!(w.send(&packet(6, 1, &init)).is_empty(), "limit {limit}");
        assert_eq!(w.r.stats().refused_oversize, 1);
    }
    // 40 fits exactly; a larger value is clamped, not trusted.
    let mut w = World::bare(NetProfile::WindowsShaped);
    w.r = NetVspResponder::new()
        .with_profile(NetProfile::WindowsShaped)
        .with_max_packet_len(40);
    assert_eq!(w.send(&packet(6, 1, &init)).len(), 1);
    // A type-7 host packet is measured by what follows its 16-byte transfer header: it is refused at 32, sent at 40.
    for (limit, sent) in [(32usize, 0usize), (40, 1)] {
        let mut w = World::ready(NetProfile::WindowsShaped, WINDOWS_BUF_ID);
        w.r = NetVspResponder::new()
            .with_profile(NetProfile::WindowsShaped)
            .with_max_packet_len(limit);
        let _ = w.send(&packet(
            6,
            1,
            &nvsp(40, &[(0, 0x65), (4, RECV_HANDLE), (8, 1)]),
        ));
        let rndis = query(1, OID_MEDIA, 4);
        assert!(w.mem.write(REQ_PFN * 4096, &rndis));
        let ctl = nvsp(40, &[(0, 0x6b), (4, 1), (8, 0xffff_ffff)]);
        let out = w.send(&gpa_direct(5, &[(rndis.len() as u32, 0, &[REQ_PFN])], &ctl));
        assert_eq!(
            out.iter().filter(|r| r.packet_type == 7).count(),
            sent,
            "limit {limit}"
        );
    }
    // The Linux profile has no guard.
    let mut l = World::bare(NetProfile::LinuxObserved);
    l.r = NetVspResponder::new().with_max_packet_len(8);
    assert_eq!(l.send(&packet(6, 1, &init)).len(), 1);
    assert_eq!(l.r.stats().refused_oversize, 0);
}

#[test]
fn hostile_flags_and_ids_never_panic_and_replies_are_completions_of_the_request() {
    let mut w = World::bare(NetProfile::WindowsShaped);
    // Every flags value, with an id and without.
    for flags in 0..=u16::MAX {
        let out = w.send(&packet_flags(
            6,
            1,
            flags,
            &nvsp(28, &[(0, 1), (4, 0x60001), (8, 0x60001)]),
        ));
        assert_eq!(out.len(), usize::from(flags & 1 != 0), "flags {flags:#x}");
        if let Some(r) = out.first() {
            assert_eq!((r.packet_type, r.flags, r.transaction_id), (0xb, 0, 1));
        }
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut w = World::bare(NetProfile::WindowsShaped);
    for _ in 0..6000 {
        let len = [0usize, 4, 8, 12, 28, 40, 48][(next() % 7) as usize];
        let mut payload: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if len >= 4 {
            let kinds = [
                1u32,
                0x7d,
                0x64,
                0x65,
                0x68,
                0x69,
                0x6b,
                0x66,
                0,
                0xffff_ffff,
            ];
            let k = kinds[(next() % kinds.len() as u64) as usize];
            payload[0..4].copy_from_slice(&k.to_le_bytes());
        }
        let txid = [0u64, 1, u64::MAX, next()][(next() % 4) as usize];
        let flags = (next() & 0xffff) as u16;
        let out = w.send(&packet_flags(6, txid, flags, &payload));
        for r in &out {
            assert!(
                flags & 1 != 0 && txid != 0,
                "reply to a request nobody awaits"
            );
            assert_eq!((r.packet_type, r.flags, r.transaction_id), (0xb, 0, txid));
            assert!(r.payload.len() <= 40);
        }
    }
    let s = w.r.stats();
    assert_eq!(s.accounted(), s.packets);
    assert!(s.dropped_no_completion > 50);
}
