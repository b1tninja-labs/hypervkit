//! Transmit checksum insertion: the descriptors a driver writes, the frame the host gets, and hostile offsets.
#![allow(clippy::cast_possible_truncation)]

mod e1000_common;

use e1000_common::*;
use hypervkit_nic_legacy::e1000::{self as e};

const EOP_RS: u8 = e::CMD_EOP | e::CMD_RS;
const DATA: u8 = e::CMD_DEXT | e::CMD_EOP | e::CMD_RS;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// The one's complement sum of big-endian words (RFC 1071), written apart from the model's.
fn sum(data: &[u8]) -> u16 {
    let mut s = 0u32;
    for (i, &b) in data.iter().enumerate() {
        s += u32::from(b) << if i % 2 == 0 { 8 } else { 0 };
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// An Ethernet, IPv4 and TCP or UDP frame with `payload` bytes, the IP checksum zero and the transport checksum field
/// holding the pseudo-header sum, as a driver using offload hands it over.
fn packet(proto: u8, payload: usize) -> Vec<u8> {
    let l4 = if proto == TCP { 20 } else { 8 } + payload;
    let mut f = frame_to([0xff; 6], 34 + l4);
    f[14..34].fill(0);
    f[14] = 0x45;
    f[16..18].copy_from_slice(&((20 + l4) as u16).to_be_bytes());
    f[22] = 64;
    f[23] = proto;
    f[26..34].copy_from_slice(&[10, 0, 2, 15, 10, 0, 2, 2]);
    let at = 34 + l4_offset(proto);
    let pseudo = pseudo_header(&f);
    f[at..at + 2].copy_from_slice(&sum(&pseudo).to_be_bytes());
    f
}

fn l4_offset(proto: u8) -> usize {
    if proto == TCP { 16 } else { 6 }
}

fn pseudo_header(f: &[u8]) -> Vec<u8> {
    let mut p = f[26..34].to_vec();
    p.extend_from_slice(&[0, f[23]]);
    p.extend_from_slice(&((f.len() - 34) as u16).to_be_bytes());
    p
}

fn ip_ok(f: &[u8]) -> bool {
    sum(&f[14..34]) == 0xffff
}

fn l4_ok(f: &[u8]) -> bool {
    let mut all = pseudo_header(f);
    all.extend_from_slice(&f[34..]);
    sum(&all) == 0xffff
}

/// Put a raw 16-byte descriptor at slot `i`.
fn put(r: &mut Rig, i: u32, d: [u8; 16]) {
    r.put_bytes(TX_RING + u64::from(i) * 16, &d);
}

/// `ip` and `tu` are (start, offset, end).
fn context(ip: (u8, u8, u16), tu: (u8, u8, u16), tucmd: u8) -> [u8; 16] {
    let mut d = [0; 16];
    (d[0], d[1], d[4], d[5]) = (ip.0, ip.1, tu.0, tu.1);
    d[2..4].copy_from_slice(&ip.2.to_le_bytes());
    d[6..8].copy_from_slice(&tu.2.to_le_bytes());
    d[11] = e::CMD_DEXT | tucmd;
    d
}

fn data(addr: u64, len: usize, cmd: u8, popts: u8) -> [u8; 16] {
    let mut d = [0; 16];
    d[..8].copy_from_slice(&addr.to_le_bytes());
    d[8..12].copy_from_slice(&(len as u32 | 1 << 20 | u32::from(cmd) << 24).to_le_bytes());
    d[13] = popts;
    d
}

fn legacy(addr: u64, len: usize, cso: u8, cmd: u8, css: u8) -> [u8; 16] {
    let mut d = [0; 16];
    d[..8].copy_from_slice(&addr.to_le_bytes());
    d[8..10].copy_from_slice(&(len as u16).to_le_bytes());
    (d[10], d[11], d[13]) = (cso, cmd, css);
    d
}

fn up() -> Rig {
    let mut r = Rig::new();
    r.driver_up();
    r
}

const IP: (u8, u8, u16) = (14, 24, 33);
const TU_TCP: (u8, u8, u16) = (34, 50, 0);
const TU_UDP: (u8, u8, u16) = (34, 40, 0);
const BOTH: u8 = e::POPTS_IXSM | e::POPTS_TXSM;

/// Send `f` through a context descriptor at slot `slot` and a data descriptor after it.
fn send(r: &mut Rig, slot: u32, f: &[u8], ctx: [u8; 16], popts: u8) -> Option<Vec<u8>> {
    r.put_bytes(TX_BUF, f);
    put(r, slot % RING_DESCS, ctx);
    put(
        r,
        (slot + 1) % RING_DESCS,
        data(TX_BUF, f.len(), DATA, popts),
    );
    r.wr(e::TDT, (slot + 2) % RING_DESCS);
    r.dev.take_tx()
}

#[test]
fn context_offload_fills_the_ip_and_tcp_checksums() {
    let mut r = up();
    // an odd payload length
    let f = packet(TCP, 101);
    let out = send(&mut r, 0, &f, context(IP, TU_TCP, 0x01), BOTH).unwrap();
    assert!(ip_ok(&out) && l4_ok(&out));
    let mut same = out.clone();
    same[24..26].copy_from_slice(&f[24..26]);
    same[50..52].copy_from_slice(&f[50..52]);
    assert_eq!(same, f, "nothing but the two fields changed");
    assert_eq!(r.dev.counters().tx_checksums_inserted, 2);
}

#[test]
fn popts_selects_each_checksum_and_the_context_persists() {
    let mut r = up();
    let f = packet(UDP, 30);
    let out = send(&mut r, 0, &f, context(IP, TU_UDP, 0), e::POPTS_TXSM).unwrap();
    assert!(l4_ok(&out));
    assert_eq!(&out[24..26], &[0, 0], "IXSM clear: the IP checksum is left");
    // no context descriptor this time
    r.put_bytes(TX_BUF, &f);
    put(&mut r, 2, data(TX_BUF, f.len(), DATA, e::POPTS_IXSM));
    r.wr(e::TDT, 3);
    let out = r.dev.take_tx().unwrap();
    assert!(ip_ok(&out));
    assert_eq!(out[34..], f[34..]);
    put(&mut r, 3, data(TX_BUF, f.len(), DATA, 0));
    r.wr(e::TDT, 4);
    assert_eq!(r.dev.take_tx(), Some(f));
}

#[test]
fn an_end_offset_limits_the_sum() {
    let mut r = up();
    let f = frame_to([0xff; 6], 80);
    let out = send(
        &mut r,
        0,
        &f,
        context((14, 20, 40), (0, 0, 0), 0),
        e::POPTS_IXSM,
    )
    .unwrap();
    let mut want = f.clone();
    let c = !sum(&f[14..=40]);
    want[20..22].copy_from_slice(&c.to_be_bytes());
    assert_eq!(out, want);
}

#[test]
fn a_zero_transport_checksum_is_stored_as_all_ones() {
    let mut r = up();
    let mut f = vec![0u8; 64];
    f[34..36].copy_from_slice(&[0xff, 0xff]);
    let out = send(&mut r, 0, &f, context(IP, (34, 40, 0), 0), e::POPTS_TXSM).unwrap();
    assert_eq!(&out[40..42], &[0xff, 0xff]);
}

#[test]
fn legacy_ic_inserts_over_css_to_the_end() {
    let mut r = up();
    let f = packet(TCP, 40);
    r.put_bytes(TX_BUF, &f);
    put(
        &mut r,
        0,
        legacy(TX_BUF, f.len(), 50, EOP_RS | e::CMD_IC, 34),
    );
    r.wr(e::TDT, 1);
    assert!(l4_ok(&r.dev.take_tx().unwrap()));
    assert_eq!(r.dev.counters().tx_checksums_inserted, 1);
    // without IC, CSO and CSS mean nothing
    put(&mut r, 1, legacy(TX_BUF, f.len(), 255, EOP_RS, 255));
    r.wr(e::TDT, 2);
    assert_eq!(r.dev.take_tx(), Some(f));
}

#[test]
fn legacy_css_comes_from_the_first_descriptor_and_cso_from_the_last() {
    let mut r = up();
    let f = packet(TCP, 40);
    r.put_bytes(TX_BUF, &f);
    put(&mut r, 0, legacy(TX_BUF, 20, 0, 0, 34));
    put(
        &mut r,
        1,
        legacy(TX_BUF + 20, f.len() - 20, 50, EOP_RS | e::CMD_IC, 0),
    );
    r.wr(e::TDT, 2);
    assert!(l4_ok(&r.dev.take_tx().unwrap()));
}

#[test]
fn padding_follows_the_checksum() {
    let mut r = up();
    let f = packet(UDP, 1);
    let out = send(&mut r, 0, &f, context(IP, TU_UDP, 0), BOTH).unwrap();
    assert_eq!(out.len(), 60);
    assert!(ip_ok(&out) && l4_ok(&out[..f.len()]));
    // an offset in the padding is outside the packet: nothing is inserted
    let ctx = context(IP, (34, 50, 0), 0);
    let out = send(&mut r, 2, &f, ctx, e::POPTS_TXSM).unwrap();
    assert_eq!((&out[..f.len()], out.len()), (&f[..], 60));
    assert_eq!(r.dev.counters().tx_checksum_bad_offsets, 1);
}

/// `f` with its IP or transport checksum filled in.
fn filled(f: &[u8], popts: u8) -> Vec<u8> {
    let mut r = up();
    send(&mut r, 0, f, context(IP, TU_TCP, 0), popts).unwrap()
}

#[test]
fn a_context_offset_outside_the_frame_skips_that_checksum_only() {
    let f = packet(TCP, 10);
    let len = f.len() as u8;
    let bad = [
        (len, 24, 0),
        (255, 24, 0),
        (14, len - 1, 0),
        (14, 255, 0),
        (14, 24, u16::from(len)),
        (14, 24, u16::MAX),
        (14, 24, 13),
    ];
    let ip_only = filled(&f, e::POPTS_IXSM);
    let tu_only = filled(&f, e::POPTS_TXSM);
    for field in bad {
        for (ip, tu, want) in [(field, TU_TCP, &tu_only), (IP, field, &ip_only)] {
            let mut r = up();
            assert_eq!(
                send(&mut r, 0, &f, context(ip, tu, 0), BOTH).as_ref(),
                Some(want),
                "{field:?}"
            );
            let c = r.dev.counters();
            assert_eq!((c.tx_checksum_bad_offsets, c.tx_frames_dropped), (1, 0));
            assert_eq!(c.tx_checksums_inserted, 1);
        }
    }
}

#[test]
fn a_legacy_offset_outside_the_frame_sends_it_unchanged() {
    let f = packet(TCP, 10);
    let len = f.len() as u8;
    for (cso, css) in [(50, len), (50, 255), (len - 1, 34), (255, 34)] {
        let mut r = up();
        r.put_bytes(TX_BUF, &f);
        let d = legacy(TX_BUF, f.len(), cso, EOP_RS | e::CMD_IC, css);
        put(&mut r, 0, d);
        r.wr(e::TDT, 1);
        assert_eq!(r.dev.take_tx().as_ref(), Some(&f), "{cso} {css}");
        let c = r.dev.counters();
        assert_eq!((c.tx_checksum_bad_offsets, c.tx_checksums_inserted), (1, 0));
    }
}

#[test]
fn popts_comes_from_the_first_data_descriptor() {
    let f = packet(TCP, 40);
    for (first, last) in [(BOTH, 0), (0, BOTH)] {
        let mut r = up();
        r.put_bytes(TX_BUF, &f);
        put(&mut r, 0, context(IP, TU_TCP, 0));
        put(&mut r, 1, data(TX_BUF, 20, e::CMD_DEXT, first));
        put(&mut r, 2, data(TX_BUF + 20, f.len() - 20, DATA, last));
        r.wr(e::TDT, 3);
        let out = r.dev.take_tx().unwrap();
        if first == BOTH {
            assert!(ip_ok(&out) && l4_ok(&out));
        } else {
            assert_eq!(out, f);
        }
        // the next packet does not inherit the choice
        put(&mut r, 3, data(TX_BUF, f.len(), DATA, last));
        r.wr(e::TDT, 4);
        assert_eq!(r.dev.take_tx().unwrap() == f, last == 0);
    }
}

#[test]
fn a_segmentation_context_does_not_replace_the_checksum_context() {
    let mut r = up();
    let f = packet(TCP, 40);
    put(&mut r, 0, context(IP, TU_TCP, 0));
    put(&mut r, 1, context((0, 0, 0), (0, 2, 0), e::CMD_TSE));
    r.put_bytes(TX_BUF, &f);
    put(&mut r, 2, data(TX_BUF, f.len(), DATA, BOTH));
    r.wr(e::TDT, 3);
    let out = r.dev.take_tx().unwrap();
    assert!(ip_ok(&out) && l4_ok(&out));
    // a segmentation context alone leaves no checksum context
    let mut r = up();
    let tso = context(IP, TU_TCP, e::CMD_TSE);
    assert_eq!(send(&mut r, 0, &f, tso, BOTH), None);
    assert_eq!(r.dev.counters().tx_checksum_no_context, 1);
}

#[test]
fn popts_without_a_context_drops_the_frame_also_after_a_reset() {
    let mut r = up();
    put(&mut r, 0, data(TX_BUF, 64, DATA, e::POPTS_TXSM));
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_checksum_no_context, 1);
    assert_eq!(r.dev.counters().tx_frames_dropped, 1);
    put(&mut r, 1, context(IP, TU_TCP, 0));
    r.wr(e::TDT, 2);
    r.driver_up();
    put(&mut r, 0, data(TX_BUF, 64, DATA, e::POPTS_TXSM));
    r.wr(e::TDT, 1);
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_checksum_no_context, 2);
}

#[test]
fn segmentation_is_refused_once_per_packet() {
    let mut r = up();
    // a 20000-byte send over two descriptors: refused as TSO, not as oversize
    put(&mut r, 0, context(IP, TU_TCP, 0x07));
    put(
        &mut r,
        1,
        data(TX_BUF, 16000, e::CMD_DEXT | e::CMD_TSE, BOTH),
    );
    put(&mut r, 2, data(TX_BUF, 4000, DATA | e::CMD_TSE, BOTH));
    r.wr(e::TDT, 3);
    assert_eq!(r.dev.take_tx(), None);
    let c = r.dev.counters();
    assert_eq!(
        (c.tx_tso_refused, c.tx_frames_dropped, c.tx_oversize),
        (1, 1, 0)
    );
    assert_eq!(r.tx_status(2), e::STAT_DD);
    // a small one is refused too, and the next plain frame goes out
    put(&mut r, 3, data(TX_BUF, 64, DATA | e::CMD_TSE, BOTH));
    put(&mut r, 4, legacy(TX_BUF, 64, 0, EOP_RS, 0));
    r.wr(e::TDT, 5);
    assert_eq!(r.dev.take_tx(), Some(vec![0; 64]));
    assert_eq!(r.dev.take_tx(), None);
    assert_eq!(r.dev.counters().tx_tso_refused, 2);
}
