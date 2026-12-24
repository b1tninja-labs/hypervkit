//! Parsing and building of the frames the NAT reads and writes: Ethernet, ARP (RFC 826), IPv4 (RFC 791), UDP
//! (RFC 768), ICMP echo (RFC 792) and TCP (RFC 9293). Every parser checks lengths before use.

use std::net::Ipv4Addr;

pub(crate) const ETH: usize = 14;
pub(crate) const BROADCAST: [u8; 6] = [0xff; 6];
pub(crate) const ET_IPV4: u16 = 0x0800;
pub(crate) const ET_ARP: u16 = 0x0806;
pub(crate) const ICMP: u8 = 1;
pub(crate) const TCP: u8 = 6;
pub(crate) const UDP: u8 = 17;

pub(crate) const FIN: u8 = 0x01;
pub(crate) const SYN: u8 = 0x02;
pub(crate) const RST: u8 = 0x04;
pub(crate) const PSH: u8 = 0x08;
pub(crate) const ACK: u8 = 0x10;

pub(crate) fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

pub(crate) fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub(crate) fn ip4(b: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::from(be32(b, at))
}

pub(crate) fn mac(b: &[u8], at: usize) -> [u8; 6] {
    let mut m = [0; 6];
    m.copy_from_slice(&b[at..at + 6]);
    m
}

/// The Internet checksum over the parts, each but the last of even length.
pub(crate) fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u64;
    for p in parts {
        let mut words = p.chunks_exact(2);
        for w in &mut words {
            sum += u64::from(u16::from_be_bytes([w[0], w[1]]));
        }
        if let [last] = words.remainder() {
            sum += u64::from(*last) << 8;
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0)
}

fn pseudo(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: usize) -> [u8; 12] {
    let mut p = [0; 12];
    p[..4].copy_from_slice(&src.octets());
    p[4..8].copy_from_slice(&dst.octets());
    p[9] = proto;
    p[10..].copy_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    p
}

/// An IPv4 packet whose header was checked.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ip<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub payload: &'a [u8],
}

/// Why an IPv4 packet was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpError {
    Malformed,
    Fragment,
}

pub(crate) fn parse_ipv4(p: &[u8]) -> Result<Ip<'_>, IpError> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return Err(IpError::Malformed);
    }
    let header = usize::from(p[0] & 0x0f) * 4;
    let total = usize::from(be16(p, 2));
    if header < 20 || total < header || total > p.len() || checksum(&[&p[..header]]) != 0 {
        return Err(IpError::Malformed);
    }
    // More-fragments or a non-zero offset.
    if be16(p, 6) & 0x3fff != 0 {
        return Err(IpError::Fragment);
    }
    Ok(Ip {
        src: ip4(p, 12),
        dst: ip4(p, 16),
        proto: p[9],
        payload: &p[header..total],
    })
}

/// A UDP datagram: source port, destination port, payload.
pub(crate) fn parse_udp<'a>(ip: &Ip<'a>) -> Option<(u16, u16, &'a [u8])> {
    let p = ip.payload;
    if p.len() < 8 {
        return None;
    }
    let len = usize::from(be16(p, 4));
    if len < 8 || len > p.len() {
        return None;
    }
    let p = &p[..len];
    if be16(p, 6) != 0 && checksum(&[&pseudo(ip.src, ip.dst, UDP, len), p]) != 0 {
        return None;
    }
    Some((be16(p, 0), be16(p, 2), &p[8..]))
}

/// A TCP segment.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Segment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub data: &'a [u8],
}

pub(crate) fn parse_tcp<'a>(ip: &Ip<'a>) -> Option<Segment<'a>> {
    let p = ip.payload;
    if p.len() < 20 {
        return None;
    }
    let header = usize::from(p[12] >> 4) * 4;
    if header < 20 || header > p.len() {
        return None;
    }
    if checksum(&[&pseudo(ip.src, ip.dst, TCP, p.len()), p]) != 0 {
        return None;
    }
    let (mut mss, mut window_scale) = (None, None);
    let mut o = &p[20..header];
    // At most 40 option bytes, and each step consumes at least one.
    while let Some(&kind) = o.first() {
        if kind == 0 {
            break;
        }
        if kind == 1 {
            o = &o[1..];
            continue;
        }
        let len = usize::from(*o.get(1)?);
        if len < 2 || len > o.len() {
            return None;
        }
        if kind == 2 && len == 4 {
            mss = Some(be16(o, 2));
        }
        if kind == 3 && len == 3 {
            window_scale = Some(o[2].min(14));
        }
        o = &o[len..];
    }
    Some(Segment {
        src_port: be16(p, 0),
        dst_port: be16(p, 2),
        seq: be32(p, 4),
        ack: be32(p, 8),
        flags: p[13],
        window: be16(p, 14),
        mss,
        window_scale,
        data: &p[header..],
    })
}

/// An Ethernet frame holding an IPv4 packet. `payload` is at most 1480 bytes (the callers bound it).
pub(crate) fn ipv4_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut f = Vec::with_capacity(ETH + total);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&ET_IPV4.to_be_bytes());
    f.extend_from_slice(&[0x45, 0]);
    f.extend_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
    // Identification 0, don't fragment, TTL 64.
    f.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
    f.extend_from_slice(&src.octets());
    f.extend_from_slice(&dst.octets());
    let sum = checksum(&[&f[ETH..]]);
    f[ETH + 10..ETH + 12].copy_from_slice(&sum.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

pub(crate) fn udp(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    data: &[u8],
) -> Vec<u8> {
    let len = 8 + data.len();
    let mut p = Vec::with_capacity(len);
    p.extend_from_slice(&src_port.to_be_bytes());
    p.extend_from_slice(&dst_port.to_be_bytes());
    p.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(data);
    let sum = match checksum(&[&pseudo(src, dst, UDP, len), &p]) {
        0 => 0xffff,
        s => s,
    };
    p[6..8].copy_from_slice(&sum.to_be_bytes());
    p
}

/// The fields of a segment to send.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Head {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

pub(crate) fn tcp(src: Ipv4Addr, dst: Ipv4Addr, h: Head, options: &[u8], data: &[u8]) -> Vec<u8> {
    let header = 20 + options.len();
    let mut p = Vec::with_capacity(header + data.len());
    p.extend_from_slice(&h.src_port.to_be_bytes());
    p.extend_from_slice(&h.dst_port.to_be_bytes());
    p.extend_from_slice(&h.seq.to_be_bytes());
    p.extend_from_slice(&h.ack.to_be_bytes());
    p.push(u8::try_from(header / 4).unwrap_or(5) << 4);
    p.push(h.flags);
    p.extend_from_slice(&h.window.to_be_bytes());
    p.extend_from_slice(&[0; 4]);
    p.extend_from_slice(options);
    p.extend_from_slice(data);
    let sum = checksum(&[&pseudo(src, dst, TCP, p.len()), &p]);
    p[16..18].copy_from_slice(&sum.to_be_bytes());
    p
}
