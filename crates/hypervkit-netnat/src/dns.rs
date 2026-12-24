//! The little of DNS (RFC 1035) needed to answer a guest from the host's resolver.

use std::net::Ipv4Addr;

use crate::wire::be16;

pub(crate) const NO_ERROR: u8 = 0;
pub(crate) const FORMAT_ERROR: u8 = 1;
pub(crate) const SERVER_FAILURE: u8 = 2;
pub(crate) const NAME_ERROR: u8 = 3;
pub(crate) const NOT_IMPLEMENTED: u8 = 4;

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
const TTL_SECS: u32 = 60;

/// A query with one question.
pub(crate) struct Query {
    pub id: u16,
    flags: u16,
    /// The question section, as received.
    question: Vec<u8>,
    pub name: String,
    pub qtype: u16,
}

/// Parses a query. `Err(Some(reply))` is the error to send back; `Err(None)` gets no answer.
pub(crate) fn parse(m: &[u8]) -> Result<Query, Option<Vec<u8>>> {
    if m.len() < 12 {
        return Err(None);
    }
    let (id, flags) = (be16(m, 0), be16(m, 2));
    // A response is never answered.
    if flags & 0x8000 != 0 {
        return Err(None);
    }
    let bare = |code| {
        let q = Query {
            id,
            flags,
            question: Vec::new(),
            name: String::new(),
            qtype: 0,
        };
        Err(Some(reply(&q, code, &[])))
    };
    if flags & 0x7800 != 0 {
        return bare(NOT_IMPLEMENTED);
    }
    if be16(m, 4) != 1 {
        return bare(FORMAT_ERROR);
    }
    let mut name = String::new();
    let mut at = 12;
    loop {
        let Some(&len) = m.get(at) else {
            return bare(FORMAT_ERROR);
        };
        at += 1;
        if len == 0 {
            break;
        }
        // No compression pointer can stand in the first name of a message.
        let Some(label) = m.get(at..at + usize::from(len)).filter(|_| len <= 63) else {
            return bare(FORMAT_ERROR);
        };
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return bare(NAME_ERROR);
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|&b| char::from(b.to_ascii_lowercase())));
        at += usize::from(len);
        if name.len() > 253 {
            return bare(FORMAT_ERROR);
        }
    }
    if m.len() < at + 4 || be16(m, at + 2) != CLASS_IN {
        return bare(FORMAT_ERROR);
    }
    Ok(Query {
        id,
        flags,
        question: m[12..at + 4].to_vec(),
        name,
        qtype: be16(m, at),
    })
}

impl Query {
    pub(crate) fn wants_a(&self) -> bool {
        self.qtype == TYPE_A
    }
}

/// The answer to `q`, with one A record per address (the callers pass at most
/// [`DNS_ANSWERS`](crate::limits::DNS_ANSWERS), so it fits in 512 bytes).
pub(crate) fn reply(q: &Query, code: u8, addresses: &[Ipv4Addr]) -> Vec<u8> {
    let mut r = Vec::new();
    r.extend_from_slice(&q.id.to_be_bytes());
    // QR, the query's opcode and RD, RA.
    let flags = 0x8080 | (q.flags & 0x7900) | u16::from(code);
    r.extend_from_slice(&flags.to_be_bytes());
    r.extend_from_slice(&u16::from(!q.question.is_empty()).to_be_bytes());
    r.extend_from_slice(&u16::try_from(addresses.len()).unwrap_or(0).to_be_bytes());
    r.extend_from_slice(&[0; 4]);
    r.extend_from_slice(&q.question);
    for a in addresses {
        // The name is a pointer to the question's, at offset 12.
        r.extend_from_slice(&[0xc0, 12]);
        r.extend_from_slice(&TYPE_A.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&TTL_SECS.to_be_bytes());
        r.extend_from_slice(&4u16.to_be_bytes());
        r.extend_from_slice(&a.octets());
    }
    r
}
