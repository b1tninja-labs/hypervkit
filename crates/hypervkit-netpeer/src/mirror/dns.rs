//! A DNS responder for the names that point at the peer (RFC 1035 sections 4.1 and 4.2.1).

/// Longest query answered (RFC 1035 section 2.3.4, UDP messages).
pub const MAX_DNS_MESSAGE: usize = 512;
/// Longest name on the wire, length octets included (RFC 1035 section 3.1).
const MAX_NAME: usize = 255;
/// Time to live of an address answer, seconds. **Chosen.**
const TTL: u32 = 60;

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
const RCODE_FORMERR: u8 = 1;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;

/// What a query got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// The peer's address.
    Address,
    /// The name is served, but it has no record of the asked type or class.
    NoData,
    /// The name is not served.
    NxDomain,
    /// FORMERR or NOTIMP.
    Error,
}

/// The reply to `query`, or `None` when it is not a query that can be answered at all (dropped).
pub(super) fn respond(query: &[u8], names: &[String], ip: [u8; 4]) -> Option<(Answer, Vec<u8>)> {
    if query.len() < 12 || query.len() > MAX_DNS_MESSAGE || query[2] & 0x80 != 0 {
        return None;
    }
    // QR, AA, the query's RD, and RA: the peer is the resolver the guest was told to use.
    let header = |rcode: u8, qd: u8, an: u8| {
        let mut r = vec![query[0], query[1], 0x84 | (query[2] & 0x79), 0x80 | rcode];
        r.extend_from_slice(&[0, qd, 0, an, 0, 0, 0, 0]);
        r
    };
    if query[2] & 0x78 != 0 {
        return Some((Answer::Error, header(RCODE_NOTIMP, 0, 0)));
    }
    let formerr = || Some((Answer::Error, header(RCODE_FORMERR, 0, 0)));
    if query[4] != 0 || query[5] != 1 {
        return formerr();
    }
    let mut i = 12;
    let mut name = String::new();
    loop {
        let Some(&len) = query.get(i) else {
            return formerr();
        };
        i += 1;
        if len == 0 {
            break;
        }
        // 0xC0 is a compression pointer: a single question has nothing to point back to.
        let len = usize::from(len);
        if len > 63 || i - 12 + len >= MAX_NAME {
            return formerr();
        }
        let Some(label) = query.get(i..i + len) else {
            return formerr();
        };
        if !name.is_empty() {
            name.push('.');
        }
        // A byte that cannot be in a served name becomes one that matches none.
        name.extend(label.iter().map(|&b| {
            if b.is_ascii_graphic() && b != b'.' {
                char::from(b)
            } else {
                '\u{fffd}'
            }
        }));
        i += len;
    }
    let Some(tail) = query.get(i..i + 4) else {
        return formerr();
    };
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    let question = &query[12..i + 4];
    let (answer, rcode, an) = if !names.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
        (Answer::NxDomain, RCODE_NXDOMAIN, 0)
    } else if qtype == TYPE_A && qclass == CLASS_IN {
        (Answer::Address, 0, 1)
    } else {
        (Answer::NoData, 0, 0)
    };
    let mut r = header(rcode, 1, an);
    r.extend_from_slice(question);
    if an == 1 {
        r.extend_from_slice(&[0xc0, 12]);
        r.extend_from_slice(&TYPE_A.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&TTL.to_be_bytes());
        r.extend_from_slice(&[0, 4]);
        r.extend_from_slice(&ip);
    }
    Some((answer, r))
}

/// A name that can be served: dot-separated labels of 1 to 63 printable ASCII bytes, 253 in all.
pub(super) fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_graphic()))
}
