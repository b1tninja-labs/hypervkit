//! Tests of the `NetProfile::WindowsShaped` data path against a model of the Windows guest's receive validator and
//! send routine, built from `docs/ghidra-netvsc-datapath-findings.md` (a decompile; **no Windows guest has run**). A
//! pass says the responder meets that reading. Only the public API is used; the packet builders are the test's own.
//!
//! The validator model (`guest_validate`) is the guest's rules F1 to F2, P1 to P3 and I1 of the note plus checks V0 to V6
//! of `docs/netvsc-validator-ghidra-2026-12-20.md` section 2. P5 (`DataOffset + DataLength <= MessageLength - 0x2c`, check
//! V2) is the only mode: there is no switch, a tight message fails. Every conclusion here is from decompile; no Windows
//! guest run.
#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::assert_is_empty,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::doc_markdown
)]

use std::collections::BTreeMap;

use hypervkit_mem::GuestMemory;
use hypervkit_netvsc_protocol::parse_rndis_data;
use hypervkit_netvsp::{
    InjectRefused, MAX_INJECT_FRAME, MAX_INJECT_FRAME_WINDOWS, NetProfile, NetVspLink,
    NetVspResponder, NetVspStats, P5_MIN_TRAILING_PAD, RECV_SECTION_RING, RECV_SECTION_SIZE,
    SEND_SECTION_SIZE,
};
use hypervkit_vmbus::probe::{ProbeMemory, ProbeResponder, Reply};
use hypervkit_vmbus_protocol::SparseMemory;
use hypervkit_vmbus_protocol::packet::Packet;

const RECV_HANDLE: u32 = 0xe1e11;
const RECV_PFN0: u64 = 0x2000;
const SEND_HANDLE: u32 = 0x5e0d;
const SEND_PFN0: u64 = 0x1_0000;
const SEND_PAGES: u64 = 16;
const REQ_PFN: u64 = 0x100;
const DATA_PFN: u64 = 0x200;
const BUF_ID: u16 = 0x1981;
const NO_INDEX: u32 = u32::MAX;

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

fn nvsp(len: usize, words: &[(usize, u32)]) -> Vec<u8> {
    let mut p = vec![0u8; len];
    for &(at, v) in words {
        p[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    p
}

/// A type-9 packet: ranges are `(len, offset, pfns)`, then the NVSP message at the data offset.
fn gpa_direct(txid: u64, ranges: &[(u32, u32, Vec<u64>)], nvsp: &[u8]) -> Packet {
    let mut body = vec![0u8; 8];
    body[4..8].copy_from_slice(&(ranges.len() as u32).to_le_bytes());
    for (len, off, pfns) in ranges {
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(&off.to_le_bytes());
        for pfn in pfns {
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

fn put(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// A RNDIS request: type, length, request id, then `rest` words.
fn rndis_req(kind: u32, req_id: u32, rest: &[u32]) -> Vec<u8> {
    let mut m = vec![0u8; 12 + 4 * rest.len()];
    put(&mut m, 0, kind);
    let l = m.len() as u32;
    put(&mut m, 4, l);
    put(&mut m, 8, req_id);
    for (i, v) in rest.iter().enumerate() {
        put(&mut m, 12 + 4 * i, *v);
    }
    m
}

fn query(req_id: u32, oid: u32, buffer: usize) -> Vec<u8> {
    let mut m = rndis_req(4, req_id, &[oid, buffer as u32, 0x14, 0]);
    m.resize(m.len() + buffer, 0);
    let l = m.len() as u32;
    put(&mut m, 4, l);
    m
}

/// An Ethernet frame of `len` bytes (a broadcast destination, a source, EtherType IPv4, a counting payload).
fn frame(len: usize) -> Vec<u8> {
    let mut f: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    f[0..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 9]);
    f[12..14].copy_from_slice(&[0x08, 0x00]);
    f
}

/// The RNDIS `PACKET_MSG` the Windows guest builds (section 2.1) around `frame` with the raw PPI records `ppi`.
fn guest_msg(frame: &[u8], ppi: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 0x2c];
    put(&mut m, 0, 1);
    put(&mut m, 4, (0x2c + ppi.len() + frame.len()) as u32);
    put(&mut m, 8, (0x24 + ppi.len()) as u32);
    put(&mut m, 0xc, frame.len() as u32);
    if !ppi.is_empty() {
        put(&mut m, 0x1c, 0x24);
        put(&mut m, 0x20, ppi.len() as u32);
    }
    m.extend_from_slice(ppi);
    m.extend_from_slice(frame);
    m
}

/// `msg` with `spare` zero bytes appended after its data and `MessageLength` raised to match (what a host message carries
/// beyond a tight guest-style one).
fn with_spare(mut msg: Vec<u8>, spare: usize) -> Vec<u8> {
    msg.resize(msg.len() + spare, 0);
    let n = msg.len() as u32;
    put(&mut msg, 4, n);
    msg
}

/// A `PACKET_MSG` header with the given fields in a message of `total` zero-filled bytes.
fn raw_msg(total: usize, dof: u32, dl: u32, ppi_off: u32, ppi_len: u32) -> Vec<u8> {
    let mut m = vec![0u8; total];
    put(&mut m, 0, 1);
    put(&mut m, 4, total as u32);
    put(&mut m, 8, dof);
    put(&mut m, 0xc, dl);
    put(&mut m, 0x1c, ppi_off);
    put(&mut m, 0x20, ppi_len);
    m
}

/// A PPI record `{size, type, offset 0xc, datum}` of `size` bytes.
fn ppi_record(size: u32, kind: u32) -> Vec<u8> {
    let mut r = vec![0u8; size as usize];
    put(&mut r, 0, size);
    put(&mut r, 4, kind);
    put(&mut r, 8, 0xc);
    r
}

// ---- The guest's receive validator (model) ----

/// What the model accepted.
#[derive(Debug, PartialEq, Eq)]
enum Accepted {
    Packet { data_offset: u32, data_len: u32 },
    Indicate { status: u32 },
    Control(u32),
}

/// The data bytes of a PPI record by (type number without the internal flag): 4-byte types, the 8-byte one.
fn ppi_datum(kind: u32) -> Option<u32> {
    match kind {
        0 | 1 | 4 | 6 | 8 | 9 | 0x17 => Some(4),
        0xd => Some(8),
        _ => None,
    }
}

/// F1 and F2 for the received bytes `msg` of one range of `range_len` bytes, and V0 to V6 for a `PACKET_MSG` (from
/// decompile; no Windows guest run).
fn guest_validate(range_len: usize, msg: &[u8]) -> Result<Accepted, String> {
    if range_len < 8 || msg.len() != range_len {
        return Err(format!("range of {range_len} bytes, {} read", msg.len()));
    }
    let kind = w32(msg, 0);
    let len = w32(msg, 4) as usize;
    // F1: the length field equals the range byte count; an INDICATE of exactly 0x14 is accepted whatever the size.
    if len != range_len && !(kind == 7 && len == 0x14) {
        return Err(format!("length {len} != range {range_len}"));
    }
    if len > msg.len() {
        return Err("length beyond the bytes".into());
    }
    match kind {
        1 => validate_packet(msg, len),
        7 => validate_indicate(msg, len),
        0x8000_0008 if len != 0x10 => Err("KEEPALIVE_C body is not 8 bytes".into()),
        3 | 8 if len != 0xc => Err("HALT/KEEPALIVE body is not 4 bytes".into()),
        // INITIALIZE_C, QUERY_C, SET_C, the type-9 reply and every other type: the length rule above is all that is
        // modelled (the per-type bodies were not read into the note).
        other => Ok(Accepted::Control(other)),
    }
}

fn validate_packet(msg: &[u8], len: usize) -> Result<Accepted, String> {
    if len < 0x2c {
        return Err("PACKET_MSG under 0x2c bytes".into());
    }
    // `L`, the argument `ConvertMdlToNbl` passes: the bytes after the fixed header.
    let l = (len - 0x2c) as u64;
    let (data_offset, data_len) = (w32(msg, 8), w32(msg, 0xc));
    if l < 0x24 {
        return Err("V0: MessageLength - 0x2c under 0x24".into());
    }
    if data_offset < 0x24 {
        return Err("V1: DataOffset under 0x24".into());
    }
    // V2 (P5): DataLength <= L and DataOffset <= L - DataLength.
    let (dl, dof) = (u64::from(data_len), u64::from(data_offset));
    if dl > l || dof > l - dl {
        return Err(format!(
            "V2: DataOffset {dof:#x} + DataLength {dl:#x} over MessageLength - 0x2c ({l:#x})"
        ));
    }
    if data_len < 6 {
        return Err("V3: DataLength under 6".into());
    }
    // V4 and V6 (P2): the three OOB fields and the VC handle are zero; the reserved word at 0x28 is not examined.
    for at in [0x10, 0x14, 0x18, 0x24] {
        if w32(msg, at) != 0 {
            return Err(format!("V4/V6: field {at:#x} must be 0"));
        }
    }
    // V5 (P3, corrected): PPIOffset >= 0x24, PPILength <= 0x21c, both inside L, the PPI ends at or before DataOffset.
    let (ppi_off, ppi_len) = (w32(msg, 0x1c), w32(msg, 0x20));
    if (ppi_off, ppi_len) != (0, 0) {
        let (po, pl) = (u64::from(ppi_off), u64::from(ppi_len));
        if po < 0x24 {
            return Err("V5: PPIOffset under 0x24".into());
        }
        if pl > 0x21c {
            return Err("V5: PPILength over 0x21c".into());
        }
        if pl > l || po > l - pl {
            return Err("V5: PPI beyond MessageLength - 0x2c".into());
        }
        if po + pl > dof {
            return Err("V5: PPI runs into the data".into());
        }
        let mut at = 8 + ppi_off as usize;
        let mut left = ppi_len as usize;
        while left > 0 {
            if left < 0xc {
                return Err("PPI record under 12 bytes of room".into());
            }
            let (size, kind, off) = (w32(msg, at) as usize, w32(msg, at + 4), w32(msg, at + 8));
            if size < 0xc || size > left || off != 0xc {
                return Err(format!("PPI record size {size:#x} offset {off:#x}"));
            }
            if let Some(datum) = ppi_datum(kind & 0x7fff_ffff) {
                if size < 0xc + datum as usize {
                    return Err("PPI record too small for its type".into());
                }
            }
            // An unknown type is skipped by its size.
            at += size;
            left -= size;
        }
    }
    Ok(Accepted::Packet {
        data_offset,
        data_len,
    })
}

fn validate_indicate(msg: &[u8], len: usize) -> Result<Accepted, String> {
    if len < 0x14 {
        return Err("INDICATE under 0x14 bytes".into());
    }
    let (status, buflen, bufoff) = (w32(msg, 8), w32(msg, 0xc) as usize, w32(msg, 0x10) as usize);
    if buflen == 0 {
        if bufoff != 0 {
            return Err("status buffer offset without a buffer".into());
        }
    } else if bufoff < 0xc || 8 + bufoff + buflen > len {
        return Err("status buffer outside the message".into());
    }
    Ok(Accepted::Indicate { status })
}

/// A message the responder published, as the guest reads it.
#[derive(Debug, Clone)]
struct Delivery {
    txid: u64,
    flags: u16,
    channel_type: u32,
    nvsp_index: u32,
    range_len: usize,
    range_off: usize,
    msg: Vec<u8>,
}

struct World {
    mem: SparseMemory,
    table: BTreeMap<u32, Vec<u64>>,
    r: NetVspResponder,
    link: NetVspLink,
    txid: u64,
    /// (offset, sub_alloc_size, count, end_offset) of the last `RECV_BUF_COMPLETE`.
    sections: Option<(u32, u32, u32, u32)>,
}

impl World {
    fn build(profile: NetProfile, pad: usize, map_recv: bool) -> Self {
        let mut mem = SparseMemory::new();
        let recv: Vec<u64> = (RECV_PFN0..RECV_PFN0 + 8).collect();
        if map_recv {
            for p in &recv {
                mem.map_page(*p);
            }
        }
        for p in (REQ_PFN..REQ_PFN + 2).chain(DATA_PFN..DATA_PFN + 16) {
            mem.map_page(p);
        }
        let mut table = BTreeMap::new();
        table.insert(RECV_HANDLE, recv);
        let send: Vec<u64> = (SEND_PFN0..SEND_PFN0 + SEND_PAGES).collect();
        for p in &send {
            mem.map_page(*p);
        }
        table.insert(SEND_HANDLE, send);
        let link = NetVspLink::new();
        Self {
            mem,
            table,
            r: NetVspResponder::with_link(link.clone())
                .with_profile(profile)
                .with_trailing_pad(pad),
            link,
            txid: 100,
            sections: None,
        }
    }

    /// Nothing registered yet.
    fn bare(profile: NetProfile) -> Self {
        Self::build(profile, 0, true)
    }

    /// Receive and send buffers registered.
    fn ready(profile: NetProfile) -> Self {
        Self::with_pad(profile, 0)
    }

    fn with_pad(profile: NetProfile, pad: usize) -> Self {
        let mut w = Self::build(profile, pad, true);
        w.register_recv();
        w.register_send();
        w
    }

    fn register_recv(&mut self) {
        let reply = self.inband(&nvsp(
            40,
            &[(0, 0x65), (4, RECV_HANDLE), (8, u32::from(BUF_ID))],
        ));
        let p = &reply[0].payload;
        assert_eq!(w32(p, 4), 1, "RECV_BUF accepted");
        self.sections = Some((w32(p, 0xc), w32(p, 0x10), w32(p, 0x14), w32(p, 0x18)));
    }

    fn register_send(&mut self) {
        let reply = self.inband(&nvsp(40, &[(0, 0x68), (4, SEND_HANDLE)]));
        assert_eq!(w32(&reply[0].payload, 4), 1, "SEND_BUF accepted");
    }

    fn send(&mut self, p: &Packet) -> Vec<Reply> {
        let mut pm = ProbeMemory::new(&mut self.mem, &self.table);
        self.r.on_packet_with_memory(p, &mut pm)
    }

    fn inband(&mut self, payload: &[u8]) -> Vec<Reply> {
        self.txid += 1;
        let p = packet(6, self.txid, payload);
        self.send(&p)
    }

    fn poll(&mut self) -> Vec<Reply> {
        let mut pm = ProbeMemory::new(&mut self.mem, &self.table);
        self.r.on_poll(&mut pm)
    }

    /// The guest's reading of a type-7 packet the responder returned.
    fn delivery(&self, t: &Reply) -> Delivery {
        assert_eq!((t.packet_type, t.flags), (7, 1));
        assert_eq!(&t.payload[0..2], &BUF_ID.to_le_bytes(), "set id");
        assert_eq!(w32(&t.payload, 4), 1, "one range");
        let range_len = w32(&t.payload, 8) as usize;
        let range_off = w32(&t.payload, 12) as usize;
        let pfns = &self.table[&RECV_HANDLE];
        let msg = (range_off..range_off + range_len)
            .map(|i| {
                let gpa = pfns[i / 4096] * 4096 + (i % 4096) as u64;
                self.mem.read(gpa, 1).unwrap()[0]
            })
            .collect();
        assert_eq!(w32(&t.payload, 16), 0x6b);
        Delivery {
            txid: t.transaction_id,
            flags: t.flags,
            channel_type: w32(&t.payload, 20),
            nvsp_index: w32(&t.payload, 24),
            range_len,
            range_off,
            msg,
        }
    }

    /// The guest completes the transfer packet `d`, freeing its section.
    fn complete(&mut self, d: &Delivery) {
        let done = packet(0xb, d.txid, &nvsp(8, &[(0, 0x6c), (4, 1)]));
        let _ = self.send(&done);
    }

    /// Polls once and returns the deliveries, not yet completed.
    fn poll_deliveries(&mut self) -> Vec<Delivery> {
        let replies = self.poll();
        replies
            .iter()
            .filter(|r| r.packet_type == 7)
            .map(|r| self.delivery(r))
            .collect()
    }

    /// A RNDIS control request through a type-9 packet; the answer delivery (completed here), `None` if only the
    /// packet was completed.
    fn exchange(&mut self, rndis: &[u8]) -> Option<Delivery> {
        assert!(self.mem.write(REQ_PFN * 4096, rndis));
        self.txid += 1;
        let p = gpa_direct(
            self.txid,
            &[(rndis.len() as u32, 0, vec![REQ_PFN])],
            &nvsp(40, &[(0, 0x6b), (4, 1), (8, NO_INDEX)]),
        );
        let replies = self.send(&p);
        let last = replies.last().expect("completed");
        assert_eq!(last.packet_type, 0xb);
        assert_eq!(&last.payload[0..8], &[0x6c, 0, 0, 0, 1, 0, 0, 0]);
        if replies.len() == 1 {
            return None;
        }
        let d = self.delivery(&replies[0]);
        self.complete(&d);
        Some(d)
    }

    /// A data packet through type 9: the section's first bytes `head` (when `index` is a real one) and `ranges` of bytes.
    fn data_packet(
        &mut self,
        head: &[u8],
        ranges: &[&[u8]],
        index: u32,
        size: u32,
        words: usize,
    ) -> Vec<Reply> {
        if index != NO_INDEX && (index as usize) < 10 {
            let gpa = SEND_PFN0 * 4096 + u64::from(index) * u64::from(SEND_SECTION_SIZE);
            assert!(self.mem.write(gpa, head));
        }
        let mut specs = Vec::new();
        for (i, bytes) in ranges.iter().enumerate() {
            let pfn = DATA_PFN + i as u64;
            assert!(self.mem.write(pfn * 4096, bytes));
            specs.push((bytes.len() as u32, 0, vec![pfn]));
        }
        self.txid += 1;
        let mut n = nvsp(40, &[(0, 0x6b), (4, 0), (8, index), (12, size)]);
        n.truncate(words);
        let p = gpa_direct(self.txid, &specs, &n);
        self.send(&p)
    }

    fn stats(&self) -> NetVspStats {
        self.r.stats()
    }
}

/// Splits `msg` at `n` bytes: the head for a send section, the rest for one range.
fn hybrid(w: &mut World, msg: &[u8], n: usize, index: u32) -> Vec<Reply> {
    w.data_packet(&msg[..n], &[&msg[n..]], index, n as u32, 40)
}

// ---- The validator model itself, so it can fail ----

#[test]
fn the_validator_model_rejects_what_the_guest_rejects() {
    let f = frame(60);
    // A host-style message: the guest-style bytes plus the 0x24 spare bytes check V2 needs.
    let good = with_spare(guest_msg(&f, &[]), P5_MIN_TRAILING_PAD);
    assert_eq!(
        guest_validate(good.len(), &good),
        Ok(Accepted::Packet {
            data_offset: 0x24,
            data_len: 60
        })
    );
    // F1: a length field that is not the range byte count.
    assert!(guest_validate(good.len() + 4, &[good.clone(), vec![0; 4]].concat()).is_err());
    assert!(guest_validate(good.len() - 1, &good[..good.len() - 1]).is_err());
    // P2: OOB and the VC handle must be zero; the reserved word is not examined.
    for at in [0x10, 0x14, 0x18, 0x24] {
        let mut m = good.clone();
        put(&mut m, at, 1);
        assert!(guest_validate(m.len(), &m).is_err(), "{at:#x}");
    }
    let mut m = good.clone();
    put(&mut m, 0x28, 0xdead_beef);
    assert!(guest_validate(m.len(), &m).is_ok(), "reserved word");
    // DataOffset under 0x24, data past the message.
    let mut m = good.clone();
    put(&mut m, 8, 0x20);
    assert!(guest_validate(m.len(), &m).is_err());
    let mut m = good.clone();
    put(&mut m, 0xc, 61);
    assert!(guest_validate(m.len(), &m).is_err());
    // INDICATE: 0x14 is accepted whatever the range; another length must equal it.
    let ind = [7u32, 0x14, 0x4001_000b, 0, 0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect::<Vec<u8>>();
    assert!(guest_validate(20, &ind).is_ok());
    let longer = [ind.clone(), vec![0; 8]].concat();
    assert!(
        guest_validate(28, &longer).is_ok(),
        "0x14 in a larger range"
    );
    let mut odd = longer.clone();
    put(&mut odd, 4, 0x18);
    assert!(guest_validate(28, &odd).is_err(), "0x18 in a 28 range");
    let mut m = ind.clone();
    put(&mut m, 0xc, 4);
    assert!(
        guest_validate(20, &m).is_err(),
        "a buffer length with no room"
    );
    // V0: MessageLength under 0x50. V1: DataOffset under 0x24 (a spare-padded message so only V1 can object).
    let m = raw_msg(0x4f, 0x24, 6, 0, 0);
    assert!(guest_validate(m.len(), &m).unwrap_err().starts_with("V0"));
    let m = raw_msg(0x100, 0x20, 6, 0, 0);
    assert!(guest_validate(m.len(), &m).unwrap_err().starts_with("V1"));
    // V2: a tight message (no spare bytes) fails, and one spare byte short still fails.
    let tight = guest_msg(&f, &[]);
    assert!(
        guest_validate(tight.len(), &tight)
            .unwrap_err()
            .starts_with("V2")
    );
    let short = with_spare(guest_msg(&f, &[]), P5_MIN_TRAILING_PAD - 1);
    assert!(
        guest_validate(short.len(), &short)
            .unwrap_err()
            .starts_with("V2")
    );
    // V3: DataLength 5 (the message is otherwise valid).
    let m = raw_msg(0x2c + 0x24 + 5 + 0x24, 0x24, 5, 0, 0);
    assert!(guest_validate(m.len(), &m).unwrap_err().starts_with("V3"));
    let m = raw_msg(0x2c + 0x24 + 6 + 0x24, 0x24, 6, 0, 0);
    assert!(guest_validate(m.len(), &m).is_ok(), "DataLength 6");
    // V5, one failing case per clause (the old note had the 0x21c limit on the offset; it is on the length).
    let big = 0x2c + 0x24 + 0x21d + 0x24 + 0x40;
    let dof_big = 0x24 + 0x21d;
    let m = raw_msg(big, dof_big, 6, 0x24, 0x21d);
    assert_eq!(
        guest_validate(m.len(), &m).unwrap_err(),
        "V5: PPILength over 0x21c"
    );
    let m = raw_msg(0x100, 0x44, 6, 0x20, 0x10);
    assert_eq!(
        guest_validate(m.len(), &m).unwrap_err(),
        "V5: PPIOffset under 0x24"
    );
    let m = raw_msg(0x100, 0x30, 6, 0x24, 0x10);
    assert_eq!(
        guest_validate(m.len(), &m).unwrap_err(),
        "V5: PPI runs into the data"
    );
    let m = raw_msg(0x80, 0x24, 6, 0x24, 0x40);
    assert_eq!(
        guest_validate(m.len(), &m).unwrap_err(),
        "V5: PPI beyond MessageLength - 0x2c"
    );
    // A PPIOffset above 0x21c is fine when the PPI is small and the data follows it (the offset is not what 0x21c bounds).
    let rec = ppi_record(0x10, 0x55);
    let mut m = raw_msg(0x2c + 0x230 + 0x10 + 8 + 0x24, 0x240 + 0x10, 8, 0x230, 0x10);
    m[8 + 0x230..8 + 0x240].copy_from_slice(&rec);
    assert!(guest_validate(m.len(), &m).is_ok(), "PPIOffset 0x230");
    // KEEPALIVE_C is 0x10 bytes.
    let mut k = rndis_req(0x8000_0008, 1, &[0]);
    assert!(guest_validate(k.len(), &k).is_ok());
    k.truncate(12);
    put(&mut k, 4, 12);
    assert!(guest_validate(12, &k).is_err());
}

// ---- Test 1 and the P5 question ----

#[test]
fn rndis_packet_msg_passes_the_windows_body_checks() {
    let mut w = World::ready(NetProfile::WindowsShaped);
    for len in [14usize, 15, 60, 64, 1514, MAX_INJECT_FRAME_WINDOWS] {
        let f = frame(len);
        w.r.inject_frame(&f).unwrap();
        let d = w.poll_deliveries();
        assert_eq!(d.len(), 1, "frame of {len}");
        let d = &d[0];
        assert_eq!(d.channel_type, 0, "data");
        // V0 to V6 and F1 through the model (a frame under 6 bytes is outside MIN_FRAME).
        let accepted = guest_validate(d.range_len, &d.msg).unwrap();
        assert_eq!(
            accepted,
            Accepted::Packet {
                data_offset: 0x24,
                data_len: len as u32
            }
        );
        // The shape: header 0x2c, frame right after, then exactly the 0x24 spare bytes V2 needs; MessageLength is the
        // range length.
        assert_eq!(d.range_len, 0x2c + len + P5_MIN_TRAILING_PAD);
        assert_eq!(w32(&d.msg, 4) as usize, d.range_len, "MessageLength");
        let limit = w32(&d.msg, 4) as usize - 0x2c;
        assert!(limit >= 0x24, "V0");
        assert!(w32(&d.msg, 8) >= 0x24, "V1");
        assert!(
            (w32(&d.msg, 0xc) as usize) <= limit
                && (w32(&d.msg, 8) as usize) <= limit - w32(&d.msg, 0xc) as usize,
            "V2"
        );
        assert!(w32(&d.msg, 0xc) >= 6, "V3");
        for at in [0x10usize, 0x14, 0x18, 0x24] {
            assert_eq!(w32(&d.msg, at), 0, "V4/V6 at {at:#x}");
        }
        assert_eq!(w32(&d.msg, 0x1c), 0, "PPIOffset");
        assert_eq!(w32(&d.msg, 0x20), 0, "PPILength");
        assert_eq!(&d.msg[0x2c..0x2c + len], &f[..]);
        assert!(d.msg[0x2c + len..].iter().all(|b| *b == 0), "spare bytes");
        assert_eq!(parse_rndis_data(&d.msg).unwrap(), &f[..]);
        w.complete(d);
    }
    assert_eq!(w.stats().inject_published, 6);
}

#[test]
fn windows_profile_injects_at_most_the_padded_section_and_linux_is_unchanged() {
    assert_eq!(MAX_INJECT_FRAME_WINDOWS, 1648);
    assert_eq!(MAX_INJECT_FRAME, 1684);
    let mut w = World::ready(NetProfile::WindowsShaped);
    // The longest frame fits with its pad; one byte more is refused and counted, not queued.
    w.r.inject_frame(&frame(MAX_INJECT_FRAME_WINDOWS)).unwrap();
    for len in [MAX_INJECT_FRAME_WINDOWS + 1, MAX_INJECT_FRAME] {
        assert_eq!(
            w.r.inject_frame(&frame(len)),
            Err(InjectRefused::TooLong),
            "{len}"
        );
    }
    assert_eq!(w.link.queue_len(), 1);
    assert_eq!(w.poll_deliveries().len(), 1);
    let s = w.stats();
    assert_eq!(
        (
            s.inject_refused_size,
            s.inject_pad_dropped,
            s.inject_published
        ),
        (2, 0, 1)
    );
    // The Linux profile still takes the full section and sends a tight message.
    let mut l = World::ready(NetProfile::LinuxObserved);
    l.r.inject_frame(&frame(MAX_INJECT_FRAME)).unwrap();
    let d = l.poll_deliveries().remove(0);
    assert_eq!(d.range_len, 0x2c + MAX_INJECT_FRAME);
    assert_eq!(d.range_len, RECV_SECTION_SIZE as usize);
}

#[test]
fn a_tight_packet_msg_is_rejected_by_v2_and_the_pad_table_holds() {
    // Check V2 of docs/netvsc-validator-ghidra-2026-12-20.md (from decompile; no Windows guest run): a message needs at
    // least 0x24 spare bytes after the data while MessageLength equals the range length.
    let f = frame(60);
    let tight = guest_msg(&f, &[]);
    let err = guest_validate(tight.len(), &tight).unwrap_err();
    assert!(err.starts_with("V2"), "{err}");
    for (pad, accepted) in [
        (0usize, false),
        (P5_MIN_TRAILING_PAD - 1, false),
        (P5_MIN_TRAILING_PAD, true),
        (P5_MIN_TRAILING_PAD + 100, true),
    ] {
        let m = with_spare(guest_msg(&f, &[]), pad);
        assert_eq!(guest_validate(m.len(), &m).is_ok(), accepted, "pad {pad}");
        assert_eq!(parse_rndis_data(&m).unwrap(), &f[..]);
    }
    assert_eq!(P5_MIN_TRAILING_PAD, 0x24);
    // The Windows profile never publishes a tight message, whatever pad is asked for (the knob only raises it).
    for asked in [0usize, 1, P5_MIN_TRAILING_PAD - 1, P5_MIN_TRAILING_PAD] {
        let mut w = World::with_pad(NetProfile::WindowsShaped, asked);
        w.r.inject_frame(&f).unwrap();
        let d = w.poll_deliveries().remove(0);
        assert_eq!(
            d.range_len,
            0x2c + 60 + P5_MIN_TRAILING_PAD,
            "asked {asked}"
        );
        assert!(guest_validate(d.range_len, &d.msg).is_ok(), "asked {asked}");
    }
    // The Linux profile stays tight; the model rejects it, which is why it must not be sent to a Windows guest.
    let mut l = World::ready(NetProfile::LinuxObserved);
    l.r.inject_frame(&f).unwrap();
    let d = l.poll_deliveries().remove(0);
    assert_eq!(d.range_len, 0x2c + 60);
    assert!(
        guest_validate(d.range_len, &d.msg)
            .unwrap_err()
            .starts_with("V2")
    );
}

#[test]
fn trailing_pad_defaults_to_the_p5_minimum_for_the_windows_profile_only() {
    let f = frame(100);
    // Default: the minimum pad.
    let mut w = World::ready(NetProfile::WindowsShaped);
    w.r.inject_frame(&f).unwrap();
    let d = w.poll_deliveries().remove(0);
    assert_eq!(
        (d.range_len, w32(&d.msg, 4) as usize),
        (0x2c + 100 + 0x24, 0x2c + 100 + 0x24)
    );
    // A pad of 80 (above the minimum): MessageLength and the range count it, DataLength and the frame bytes do not;
    // the pad is zero.
    let mut w = World::with_pad(NetProfile::WindowsShaped, 80);
    w.r.inject_frame(&f).unwrap();
    let d = w.poll_deliveries().remove(0);
    assert_eq!(
        (d.range_len, w32(&d.msg, 4) as usize),
        (0x2c + 100 + 80, 0x2c + 100 + 80)
    );
    assert_eq!(w32(&d.msg, 0xc), 100);
    assert_eq!(&d.msg[0x2c..0x2c + 100], &f[..]);
    assert!(d.msg[0x2c + 100..].iter().all(|b| *b == 0));
    // The Linux profile ignores the knob: its bytes never change.
    let mut l = World::with_pad(NetProfile::LinuxObserved, 50);
    l.r.inject_frame(&f).unwrap();
    let d = l.poll_deliveries().remove(0);
    assert_eq!(d.range_len, 0x2c + 100);
    // A frame that fits only with the minimum pad but not with a larger one is dropped and counted apart from a
    // failing write.
    let mut w = World::with_pad(NetProfile::WindowsShaped, 100);
    w.r.inject_frame(&frame(MAX_INJECT_FRAME_WINDOWS)).unwrap();
    assert!(w.poll_deliveries().is_empty());
    let s = w.stats();
    assert_eq!(
        (
            s.inject_pad_dropped,
            s.inject_write_errors,
            s.inject_published
        ),
        (1, 0, 0)
    );
    assert_eq!(
        w.link.queue_len(),
        0,
        "the frame was taken, not wedged in the queue"
    );
    // The next frame still goes.
    w.r.inject_frame(&f).unwrap();
    assert_eq!(w.poll_deliveries().len(), 1);
    // The clamp: an absurd pad cannot overflow anything.
    let mut w = World::with_pad(NetProfile::WindowsShaped, usize::MAX);
    w.r.inject_frame(&f).unwrap();
    assert!(w.poll_deliveries().is_empty());
    assert_eq!(w.stats().inject_pad_dropped, 1);
}

#[test]
fn buffer_completions_satisfy_the_receive_and_send_validators() {
    // R6 and R7 of docs/netvsc-validator-ghidra-2026-12-20.md (from decompile; no Windows guest run).
    let mut w = World::bare(NetProfile::WindowsShaped);
    let reply = w.inband(&nvsp(
        40,
        &[(0, 0x65), (4, RECV_HANDLE), (8, u32::from(BUF_ID))],
    ));
    let p = &reply[0].payload;
    assert_eq!(w32(p, 0), 0x66, "RECV_BUF_COMPLETE");
    // R6: status exactly 1; the section list is a whole number of 0x10-byte entries.
    assert_eq!(w32(p, 4), 1, "status");
    let count = w32(p, 8) as usize;
    assert!(count >= 1, "a non-empty list");
    assert!(p.len() >= 0xc + 0x10 * count);
    assert_eq!(0x10 * count % 0x10, 0, "whole 0x10-byte entries");
    for i in 0..count {
        let at = 0xc + 0x10 * i;
        let (offset, sub, n, end) = (w32(p, at), w32(p, at + 4), w32(p, at + 8), w32(p, at + 12));
        assert_eq!(offset, 0, "Offset");
        assert!(sub >= 1, "SubAllocSize");
        assert_eq!(sub, RECV_SECTION_SIZE);
        let product = u64::from(sub) * u64::from(n);
        assert!(product < 0xffff_ffff, "product below 0xffffffff");
        assert_eq!(u64::from(end), product, "EndOffset == SubAllocSize * Count");
        // D8 (inferred): the guest refuses a list that ends past its receive buffer (its default is 16 MiB).
        assert!(
            end <= 16 * 1024 * 1024,
            "EndOffset within the guest's default buffer"
        );
    }
    // R7: SectionSize non-zero and a multiple of 8; the status dword is not examined.
    let reply = w.inband(&nvsp(40, &[(0, 0x68), (4, SEND_HANDLE)]));
    let p = &reply[0].payload;
    assert_eq!(w32(p, 0), 0x69, "SEND_BUF_COMPLETE");
    let section = w32(p, 8);
    assert!(section != 0 && section % 8 == 0, "SectionSize {section}");
    assert_eq!(section, SEND_SECTION_SIZE);
}

// ---- Test 2 and 3: range length, slot alignment ----

/// Everything the responder publishes in one run: control answers of every kind, frames, media indications.
fn publish_everything(w: &mut World) -> Vec<Delivery> {
    let mut out = Vec::new();
    let controls = [
        rndis_req(2, 1, &[1, 0, 0x4000]),
        query(2, 0x0001_0101, 0x100),
        query(3, 0x0001_0114, 4),
        query(4, 0x0101_0101, 6),
        query(5, 0xdead_beef, 4),
        rndis_req(5, 6, &[0x0001_010e, 4, 0x14, 0, 0xd]),
        rndis_req(8, 7, &[]),
        rndis_req(6, 0, &[]),
        {
            let mut q = query(8, 0x0101_0102, 6);
            put(&mut q, 0, 9);
            q
        },
    ];
    for c in &controls {
        out.extend(w.exchange(c));
    }
    for (i, len) in [14usize, 60, 1514, MAX_INJECT_FRAME_WINDOWS]
        .into_iter()
        .enumerate()
    {
        w.r.inject_frame(&frame(len)).unwrap();
        w.link.set_link(i % 2 == 0);
        for d in w.poll_deliveries() {
            w.complete(&d);
            out.push(d);
        }
    }
    out
}

#[test]
fn received_message_length_equals_range_length() {
    let mut w = World::ready(NetProfile::WindowsShaped);
    let all = publish_everything(&mut w);
    assert!(all.len() >= 17, "{} deliveries", all.len());
    for d in &all {
        let kind = w32(&d.msg, 0);
        let len = w32(&d.msg, 4) as usize;
        // F1: the range byte count is the message length exactly (the 0x14 INDICATE satisfies it too: 20 bytes).
        assert_eq!(len, d.range_len, "type {kind:#x}");
        assert_eq!(d.msg.len(), d.range_len);
        guest_validate(d.range_len, &d.msg).unwrap_or_else(|e| panic!("type {kind:#x}: {e}"));
    }
    // Control, data and indicate messages all took part.
    let kinds: Vec<u32> = all.iter().map(|d| w32(&d.msg, 0)).collect();
    for k in [
        0x8000_0002u32,
        0x8000_0004,
        0x8000_0005,
        0x8000_0006,
        0x8000_0008,
        0x8000_0009,
        1,
        7,
    ] {
        assert!(kinds.contains(&k), "{k:#x} published");
    }
}

#[test]
fn every_message_hypervkit_publishes_passes_the_guest_validator() {
    let mut w = World::ready(NetProfile::WindowsShaped);
    for d in publish_everything(&mut w) {
        assert!(
            guest_validate(d.range_len, &d.msg).is_ok(),
            "{:#x}",
            w32(&d.msg, 0)
        );
    }
    let s = w.stats();
    assert_eq!(s.accounted(), s.packets);
    assert_eq!(w.r.sections_in_flight(), 0);
}

#[test]
fn range_offset_is_slot_aligned_and_in_a_section() {
    let mut w = World::ready(NetProfile::WindowsShaped);
    let (start, size, count, end) = w.sections.unwrap();
    assert_eq!((start, size), (0, RECV_SECTION_SIZE));
    assert_eq!(end, start + count * size);
    // More publications than ring slots, so every slot is used and the ring wraps.
    let mut seen = std::collections::BTreeSet::new();
    for round in 0..(3 * RECV_SECTION_RING as usize) {
        w.r.inject_frame(&frame(60 + round)).unwrap();
        w.link.set_link(round % 3 == 0);
        let mut batch = w.poll_deliveries();
        for d in &batch {
            w.complete(d);
        }
        // `exchange` completes its own answer.
        batch.extend(w.exchange(&query(round as u32, 0x0001_0106, 4)));
        for d in &batch {
            let off = d.range_off as u32;
            assert!(off >= start && off < end, "offset {off} in a section");
            assert_eq!((off - start) % size, 0, "offset {off} slot aligned");
            assert!(d.range_len <= size as usize, "range inside its slot");
            seen.insert((off - start) / size);
        }
    }
    assert_eq!(w.r.sections_in_flight(), 0);
    assert_eq!(seen.len(), RECV_SECTION_RING as usize, "{seen:?}");
}

// ---- Test 4: keepalive ----

#[test]
fn keepalive_request_is_type_8_and_reply_is_16_bytes() {
    let mut w = World::ready(NetProfile::WindowsShaped);
    for id in [0x77u32, 0x77, 0, 0xffff_ffff, 1] {
        // The request is 12 bytes {8, 0xc, id}.
        let req = rndis_req(8, id, &[]);
        assert_eq!(req.len(), 12);
        assert_eq!((w32(&req, 0), w32(&req, 4)), (8, 0xc));
        let d = w.exchange(&req).expect("answered, again for a repeated id");
        let mut want = Vec::new();
        for v in [0x8000_0008u32, 0x10, id, 0] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(d.msg, want, "id {id:#x}");
        assert_eq!(
            guest_validate(d.range_len, &d.msg),
            Ok(Accepted::Control(0x8000_0008))
        );
    }
    assert_eq!(w.stats().rndis_keepalive, 5);
    // Linux-observed: the same request is only completed.
    let mut l = World::ready(NetProfile::LinuxObserved);
    assert!(l.exchange(&rndis_req(8, 1, &[])).is_none());
}

// ---- Test 5 and X8: media indications ----

#[test]
fn indicate_media_connect_layout() {
    for (up, status) in [(true, 0x4001_000bu32), (false, 0x4001_000c)] {
        let mut w = World::ready(NetProfile::WindowsShaped);
        w.link.set_link(up);
        let replies = w.poll();
        assert_eq!(replies.len(), 1);
        let d = w.delivery(&replies[0]);
        let mut want = Vec::new();
        for v in [7u32, 0x14, status, 0, 0] {
            want.extend_from_slice(&v.to_le_bytes());
        }
        assert_eq!(d.msg, want, "up {up}");
        assert_eq!(d.range_len, 20, "exact-length range");
        assert_eq!(d.range_off, 0, "first slot");
        assert_eq!((d.channel_type, d.nvsp_index, d.flags), (1, NO_INDEX, 1));
        assert_eq!(
            guest_validate(d.range_len, &d.msg),
            Ok(Accepted::Indicate { status })
        );
        let s = w.stats();
        assert_eq!((s.media_requested, s.media_published), (1, 1));
        assert_eq!(w.link.pending_media(), None);
        assert_eq!(w.r.sections_in_flight(), 1);
        // The guest's completion frees the section; it is a match, not a data-frame verdict.
        w.complete(&d);
        let s = w.stats();
        assert_eq!(w.r.sections_in_flight(), 0);
        assert_eq!(
            (
                s.completions_matched,
                s.inject_completed_ok,
                s.inject_completed_other
            ),
            (1, 0, 0)
        );
        // Nothing is published again until asked.
        assert!(w.poll().is_empty());
        // set_link is not a guest packet.
        assert_eq!(s.accounted(), s.packets);
    }
}

#[test]
fn media_indication_goes_out_before_queued_frames_and_the_latest_state_wins() {
    let mut w = World::ready(NetProfile::WindowsShaped);
    w.r.inject_frame(&frame(60)).unwrap();
    w.link.set_link(false);
    w.link.set_link(true);
    w.link.set_link(true);
    let d = w.poll_deliveries();
    assert_eq!(d.len(), 2);
    assert_eq!(w32(&d[0].msg, 0), 7, "the indication first");
    assert_eq!(
        w32(&d[0].msg, 8),
        0x4001_000b,
        "the last request is the one sent"
    );
    assert_eq!(w32(&d[1].msg, 0), 1, "then the frame");
    assert_ne!(d[0].range_off, d[1].range_off);
    let s = w.stats();
    assert_eq!(
        (s.media_requested, s.media_superseded, s.media_published),
        (3, 1, 1)
    );
}

#[test]
fn media_request_waits_for_a_receive_buffer_and_a_free_section() {
    let mut w = World::bare(NetProfile::WindowsShaped);
    w.link.set_link(false);
    assert!(w.poll().is_empty());
    assert!(w.poll().is_empty());
    assert_eq!(w.stats().media_no_buffer, 2);
    assert_eq!(w.link.pending_media(), Some(false), "kept");
    w.register_recv();
    let d = w.poll_deliveries();
    assert_eq!((d.len(), w32(&d[0].msg, 8)), (1, 0x4001_000c));
    w.complete(&d[0]);
    // Every section with the guest: the request waits.
    let mut held = Vec::new();
    for i in 0..RECV_SECTION_RING {
        w.link.set_link(i % 2 == 0);
        held.extend(w.poll_deliveries());
    }
    assert_eq!(held.len(), RECV_SECTION_RING as usize);
    w.link.set_link(true);
    assert!(w.poll().is_empty());
    assert_eq!(w.stats().media_no_section, 1);
    assert_eq!(w.link.pending_media(), Some(true));
    w.complete(&held[3]);
    let d = w.poll_deliveries();
    assert_eq!((d.len(), w32(&d[0].msg, 8)), (1, 0x4001_000b));
    assert_eq!(d[0].range_off, held[3].range_off, "the freed slot");
}

#[test]
fn media_request_is_discarded_by_the_linux_profile_and_a_failed_write_drops_it() {
    // Linux-observed: no bytes, the request is discarded and counted.
    let mut l = World::ready(NetProfile::LinuxObserved);
    l.link.set_link(false);
    assert!(l.poll().is_empty());
    let s = l.stats();
    assert_eq!((s.media_refused_profile, s.media_published), (1, 0));
    assert_eq!(l.link.pending_media(), None);
    assert_eq!(l.r.sections_in_flight(), 0);
    // A receive buffer the guest never backed with memory: the write fails, the request is dropped and counted.
    let mut w = World::build(NetProfile::WindowsShaped, 0, false);
    w.register_recv();
    w.link.set_link(false);
    assert!(w.poll().is_empty());
    let s = w.stats();
    assert_eq!((s.media_write_errors, s.media_published), (1, 0));
    assert_eq!(w.link.pending_media(), None);
    assert!(w.poll().is_empty());
    assert_eq!(w.stats().media_write_errors, 1, "not retried");
}

// ---- Test 6, 7 and X2: hybrid sends ----

#[test]
fn hybrid_send_is_section_then_ranges() {
    let f = frame(100);
    let ppi = ppi_record(0x10, 0);
    let msg = guest_msg(&f, &ppi);
    // The split can fall anywhere: inside the header, at its end, inside the frame, one byte from the end.
    for (n, index) in [
        (10usize, 0u32),
        (0x2c, 3),
        (0x2c + 16, 9),
        (msg.len() - 1, 1),
    ] {
        let mut w = World::ready(NetProfile::WindowsShaped);
        let replies = hybrid(&mut w, &msg, n, index);
        assert_eq!(replies.len(), 1, "split {n}");
        assert_eq!(
            (replies[0].packet_type, replies[0].payload[0..8].to_vec()),
            (0xb, vec![0x6c, 0, 0, 0, 1, 0, 0, 0])
        );
        let s = w.stats();
        assert_eq!(
            (s.data_frames, s.data_hybrid, s.data_malformed),
            (1, 1, 0),
            "split {n}"
        );
        let sink = w.link.sink().snapshot();
        assert_eq!((sink.frames, sink.bytes), (1, 100));
        assert_eq!(sink.recent.back().unwrap().len, 100);
        assert_eq!(s.accounted(), s.packets);
    }
    // Several ranges after the section: section ++ range 1 ++ range 2.
    let mut w = World::ready(NetProfile::WindowsShaped);
    let replies = w.data_packet(&msg[..20], &[&msg[20..70], &msg[70..]], 2, 20, 40);
    assert_eq!(replies.len(), 1);
    assert_eq!((w.stats().data_frames, w.stats().data_hybrid), (1, 1));
    // Index 0xffffffff with size 0 (every send of a guest with max_mdl_chain_length 0) still parses.
    let mut w = World::ready(NetProfile::WindowsShaped);
    let replies = w.data_packet(&[], &[&msg], NO_INDEX, 0, 40);
    assert_eq!(replies.len(), 1);
    let s = w.stats();
    assert_eq!((s.data_frames, s.data_hybrid, s.data_malformed), (1, 0, 0));
    // The delivered frame is the guest's, byte for byte (the sink keeps only a summary, so check the parse too).
    assert_eq!(parse_rndis_data(&msg).unwrap(), &f[..]);
}

/// Which counter a refusal must land in.
#[derive(Clone, Copy, Debug)]
enum Why {
    Shape,
    Section,
    Unreadable,
    Layout,
}

fn count_of(s: &NetVspStats, why: Why) -> u64 {
    match why {
        Why::Shape => s.data_hybrid_bad_shape,
        Why::Section => s.data_bad_section,
        Why::Unreadable => s.data_unreadable,
        Why::Layout => s.data_bad_layout,
    }
}

#[test]
fn malformed_hybrid_sends_are_refused_counted_and_completed() {
    let msg = guest_msg(&frame(60), &[]);
    let big = vec![0u8; 4000];
    let cases: Vec<(&str, u32, u32, usize, Why)> = vec![
        ("no index with a size", NO_INDEX, 5, 40, Why::Shape),
        ("a section with size 0", 0, 0, 40, Why::Shape),
        (
            "nvsp of 12 bytes: the size word reads 0",
            0,
            0,
            12,
            Why::Shape,
        ),
        ("section past the send buffer", 10, 20, 40, Why::Section),
        (
            "section index at the top",
            NO_INDEX - 1,
            20,
            40,
            Why::Section,
        ),
        (
            "size over the section",
            0,
            SEND_SECTION_SIZE + 1,
            40,
            Why::Section,
        ),
        ("size at 4 GiB", 0, u32::MAX, 40, Why::Section),
    ];
    for (name, index, size, words, why) in cases {
        let mut w = World::ready(NetProfile::WindowsShaped);
        let replies = w.data_packet(&msg[..20], &[&msg[20..]], index, size, words);
        assert_eq!(replies.len(), 1, "{name}: still completed");
        assert_eq!(replies[0].packet_type, 0xb, "{name}");
        let s = w.stats();
        assert_eq!(
            (s.data_frames, s.data_malformed, s.data_hybrid),
            (0, 1, 0),
            "{name}"
        );
        assert_eq!(count_of(&s, why), 1, "{name}: {why:?}");
        assert_eq!(s.rndis_data_completed, 1, "{name}");
        assert_eq!(s.accounted(), s.packets, "{name}");
    }
    // No send buffer registered: unreadable.
    let mut w = World::bare(NetProfile::WindowsShaped);
    w.register_recv();
    w.data_packet(&msg[..20], &[&msg[20..]], 0, 20, 40);
    assert_eq!(count_of(&w.stats(), Why::Unreadable), 1);
    // A hybrid with no range after the section is not a message (type 6 is the shape for that).
    let mut w = World::ready(NetProfile::WindowsShaped);
    w.data_packet(&msg, &[], 0, msg.len() as u32, 40);
    let s = w.stats();
    assert_eq!(
        (count_of(&s, Why::Layout), s.data_frames, s.data_hybrid),
        (1, 0, 0)
    );
    // A range of an unmapped page: unreadable.
    let mut w = World::ready(NetProfile::WindowsShaped);
    w.txid += 1;
    let p = gpa_direct(
        w.txid,
        &[(40, 0, vec![0xdead_0000])],
        &nvsp(40, &[(0, 0x6b), (4, 0), (8, 0), (12, 20)]),
    );
    assert_eq!(w.send(&p).len(), 1);
    assert_eq!(count_of(&w.stats(), Why::Unreadable), 1);
    // The section plus the ranges over the 16 KiB cap is refused before the ranges are read.
    let mut w = World::ready(NetProfile::WindowsShaped);
    let many: Vec<&[u8]> = vec![&big; 4];
    let head = vec![0u8; SEND_SECTION_SIZE as usize];
    w.data_packet(&head, &many, 0, SEND_SECTION_SIZE, 40);
    let s = w.stats();
    assert_eq!((count_of(&s, Why::Layout), s.data_frames), (1, 0));
    assert_eq!(s.accounted(), s.packets);
    // Without the section the same four ranges are 16000 bytes: under the cap, so they are read (and are not a frame).
    let mut w = World::ready(NetProfile::WindowsShaped);
    w.data_packet(&[], &many, NO_INDEX, 0, 40);
    let s = w.stats();
    assert_eq!((count_of(&s, Why::Layout), s.data_not_packet_msg), (0, 1));
}

#[test]
fn linux_profile_reads_the_ranges_only_as_before() {
    let msg = guest_msg(&frame(60), &[]);
    // A whole message in the ranges with a stale index and size: Linux delivers it (it never read them) and Windows
    // refuses the contradictory pair.
    let mut l = World::ready(NetProfile::LinuxObserved);
    l.data_packet(&[], &[&msg], 0, 0, 40);
    let s = l.stats();
    assert_eq!(
        (s.data_frames, s.data_hybrid, s.data_hybrid_bad_shape),
        (1, 0, 0)
    );
    let mut w = World::ready(NetProfile::WindowsShaped);
    w.data_packet(&[], &[&msg], 0, 0, 40);
    let s = w.stats();
    assert_eq!((s.data_frames, s.data_hybrid_bad_shape), (0, 1));
    // A hybrid-shaped packet under Linux is a truncated message, as it was.
    let mut l = World::ready(NetProfile::LinuxObserved);
    l.data_packet(&msg[..20], &[&msg[20..]], 0, 20, 40);
    let s = l.stats();
    // The ranges alone start at byte 20 of the message, which is not a PACKET_MSG.
    assert_eq!(
        (
            s.data_frames,
            s.data_malformed,
            s.data_not_packet_msg,
            s.data_hybrid
        ),
        (0, 1, 1, 0)
    );
}

#[test]
fn seeded_fuzz_of_hybrid_shapes_never_panics_and_keeps_the_accounting() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut w = World::ready(NetProfile::WindowsShaped);
    let msg = guest_msg(&frame(200), &ppi_record(0x10, 0x55));
    let mut frames = 0;
    for _ in 0..6000 {
        let index = [0u32, 1, 9, 10, NO_INDEX, NO_INDEX - 1, next() as u32][(next() % 7) as usize];
        let n = (next() % (msg.len() as u64 + 1)) as usize;
        let size = [
            n as u32,
            0,
            1,
            SEND_SECTION_SIZE,
            SEND_SECTION_SIZE + 1,
            next() as u32,
        ][(next() % 6) as usize];
        // Under 12 bytes the packet is not a data packet at all (a NVSP layout error), so start at 12.
        let words = [12usize, 16, 40][(next() % 3) as usize];
        let r = (next() % 3) as usize;
        let ranges: Vec<&[u8]> = match r {
            0 => vec![],
            1 => vec![&msg[n..]],
            _ => vec![&msg[n..], &msg[..n]],
        };
        let ranges: Vec<&[u8]> = ranges.into_iter().filter(|b| !b.is_empty()).collect();
        let before = w.stats().data_frames;
        let replies = w.data_packet(&msg[..n], &ranges, index, size, words);
        assert!(replies.len() <= 1);
        frames += w.stats().data_frames - before;
    }
    assert!(frames > 50, "the structured part reaches frames ({frames})");
    let s = w.stats();
    assert_eq!(s.accounted(), s.packets);
    assert_eq!(s.data_frames + s.data_malformed, 6000);
    assert!(s.data_hybrid > 0);
}

#[test]
fn inband_section_send_requires_index_and_size_inside_the_section() {
    let msg = guest_msg(&frame(60), &[]);
    for profile in [NetProfile::LinuxObserved, NetProfile::WindowsShaped] {
        let mut w = World::ready(profile);
        let gpa = SEND_PFN0 * 4096 + 2 * u64::from(SEND_SECTION_SIZE);
        assert!(w.mem.write(gpa, &msg));
        let try_send = |w: &mut World, index: u32, size: u32| -> NetVspStats {
            w.txid += 1;
            let p = packet(
                6,
                w.txid,
                &nvsp(40, &[(0, 0x6b), (4, 0), (8, index), (12, size)]),
            );
            let r = w.send(&p);
            assert_eq!(
                r.len(),
                1,
                "{profile:?} {index} {size}: completed either way"
            );
            w.stats()
        };
        // The guest never sends index 0xffffffff with size 0 in a type-6 packet: refused as a bad section.
        let s = try_send(&mut w, NO_INDEX, 0);
        assert_eq!((s.data_bad_section, s.data_frames), (1, 0), "{profile:?}");
        // A size under a RNDIS header, over the section, an index past the buffer.
        let s = try_send(&mut w, 2, 0x2b);
        assert_eq!(s.data_bad_section, 2, "{profile:?}");
        let s = try_send(&mut w, 2, SEND_SECTION_SIZE + 1);
        assert_eq!(s.data_bad_section, 3, "{profile:?}");
        let s = try_send(&mut w, 10, msg.len() as u32);
        assert_eq!(s.data_bad_section, 4, "{profile:?}");
        // Inside: delivered.
        let s = try_send(&mut w, 2, msg.len() as u32);
        assert_eq!((s.data_frames, s.data_bad_section), (1, 4), "{profile:?}");
        assert_eq!(s.accounted(), s.packets);
    }
}

// ---- Test 8: send completion leniency (S5) ----

/// The guest's reading of a type-0xb completion of one of its sends (S5): its payload is looked at only if it is at
/// least the version row's message size (0x28 for 6.1); type `0x6c` with status 2 is a failure, anything else, a short
/// or empty payload included, is success.
fn guest_send_completed_ok(payload: &[u8]) -> bool {
    if payload.len() < 0x28 {
        return true;
    }
    !(w32(payload, 0) == 0x6c && w32(payload, 4) == 2)
}

#[test]
fn send_completion_with_short_payload_means_success() {
    // The model: documents what the responder is allowed to send.
    assert!(guest_send_completed_ok(&[]));
    assert!(
        guest_send_completed_ok(&nvsp(8, &[(0, 0x6c), (4, 2)])),
        "short: never looked at"
    );
    assert!(guest_send_completed_ok(&nvsp(0x28, &[(0, 0x6c), (4, 1)])));
    assert!(!guest_send_completed_ok(&nvsp(0x28, &[(0, 0x6c), (4, 2)])));
    assert!(guest_send_completed_ok(&nvsp(0x28, &[(0, 0x6b), (4, 2)])));
    // Every completion the Windows responder returns for a guest send is a success under it: control, data of both
    // kinds, refused and malformed.
    let mut w = World::ready(NetProfile::WindowsShaped);
    let msg = guest_msg(&frame(60), &[]);
    let mut completions = Vec::new();
    w.txid += 1;
    assert!(w.mem.write(REQ_PFN * 4096, &query(1, 0x0001_0114, 4)));
    let ctl = gpa_direct(
        w.txid,
        &[(query(1, 0x0001_0114, 4).len() as u32, 0, vec![REQ_PFN])],
        &nvsp(40, &[(0, 0x6b), (4, 1), (8, NO_INDEX)]),
    );
    let r = w.send(&ctl);
    for t in r.iter().filter(|r| r.packet_type == 7) {
        let d = w.delivery(t);
        w.complete(&d);
    }
    completions.extend(r.into_iter().filter(|r| r.packet_type == 0xb));
    completions.extend(w.data_packet(&[], &[&msg], NO_INDEX, 0, 40));
    completions.extend(w.data_packet(&msg[..20], &[&msg[20..]], 1, 20, 40));
    completions.extend(w.data_packet(&msg[..20], &[&msg[20..]], 99, 20, 40));
    completions.extend(w.data_packet(&[], &[&msg[..10]], NO_INDEX, 0, 40));
    w.txid += 1;
    let inband = packet(
        6,
        w.txid,
        &nvsp(40, &[(0, 0x6b), (4, 0), (8, NO_INDEX), (12, 0)]),
    );
    completions.extend(w.send(&inband));
    assert_eq!(completions.len(), 6);
    for c in completions {
        assert_eq!(c.packet_type, 0xb);
        assert!(guest_send_completed_ok(&c.payload));
        assert_eq!((w32(&c.payload, 0), w32(&c.payload, 4)), (0x6c, 1));
    }
}

// ---- Test 9: PPI ----

#[test]
fn unknown_ppi_type_is_skipped_by_size() {
    let f = frame(60);
    let known = ppi_record(0x10, 0);
    let unknown = ppi_record(0x10, 0x55);
    let odd_size = ppi_record(0x14, 0x66);
    // One unknown 0x10-byte record, alone and between known ones: PPILength is their sum.
    for ppi in [
        unknown.clone(),
        [known.clone(), unknown.clone(), odd_size.clone()].concat(),
        [odd_size.clone(), unknown.clone()].concat(),
    ] {
        let m = with_spare(guest_msg(&f, &ppi), 0x24);
        assert_eq!(
            guest_validate(m.len(), &m),
            Ok(Accepted::Packet {
                data_offset: 0x24 + ppi.len() as u32,
                data_len: 60
            })
        );
        // What the guest sends the host: the host skips the PPI and finds the same frame.
        assert_eq!(parse_rndis_data(&m).unwrap(), &f[..]);
    }
    // PPILength off by 4 either way: the records no longer add up.
    let ppi = [known.clone(), unknown.clone()].concat();
    for delta in [-4i32, 4] {
        let mut m = with_spare(guest_msg(&f, &ppi), 0x24);
        put(&mut m, 0x20, (ppi.len() as i32 + delta) as u32);
        assert!(guest_validate(m.len(), &m).is_err(), "delta {delta}");
    }
    // A record that claims more than the PPI holds, one under 0xc, and a wrong inner offset.
    let mut bad = unknown.clone();
    put(&mut bad, 0, 0x20);
    let m = with_spare(guest_msg(&f, &bad), 0x24);
    assert!(guest_validate(m.len(), &m).is_err());
    let mut bad = unknown.clone();
    put(&mut bad, 0, 8);
    let m = with_spare(guest_msg(&f, &bad), 0x24);
    assert!(guest_validate(m.len(), &m).is_err());
    let mut bad = unknown.clone();
    put(&mut bad, 8, 0x10);
    let m = with_spare(guest_msg(&f, &bad), 0x24);
    assert!(guest_validate(m.len(), &m).is_err());
    // A known 4-byte type in a record with no room for its datum.
    let short = ppi_record(0xc, 0);
    let m = with_spare(guest_msg(&f, &short), 0x24);
    assert!(guest_validate(m.len(), &m).is_err());
    // PPIOffset beyond the PPI's room before the data.
    let mut m = with_spare(guest_msg(&f, &unknown), 0x24);
    put(&mut m, 0x1c, 0x21d);
    assert!(guest_validate(m.len(), &m).is_err());
    // What hvmkit publishes carries no PPI at all, which the guest accepts (G1).
    let mut w = World::ready(NetProfile::WindowsShaped);
    w.r.inject_frame(&f).unwrap();
    let d = w.poll_deliveries().remove(0);
    assert_eq!((w32(&d.msg, 0x1c), w32(&d.msg, 0x20)), (0, 0));
    assert!(guest_validate(d.range_len, &d.msg).is_ok());
}
