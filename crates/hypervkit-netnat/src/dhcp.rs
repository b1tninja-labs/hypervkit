//! The DHCP server (RFC 2131; options of RFC 2132): DISCOVER to OFFER, REQUEST to ACK or NAK.

use std::net::Ipv4Addr;

use crate::nat::{DNS_IP, GATEWAY_IP, POOL_FIRST};
use crate::wire::{be32, ip4, mac};

const COOKIE: [u8; 4] = [99, 130, 83, 99];
const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;
const NAK: u8 = 6;
const LEASE_SECS: u32 = 86_400;

/// Client MACs, most recently used last; a lease's address is its slot.
#[derive(Debug, Default)]
pub(crate) struct Leases {
    /// (client, slot), oldest use first.
    held: Vec<([u8; 6], u8)>,
}

impl Leases {
    fn address(slot: u8) -> Ipv4Addr {
        let [a, b, c, _] = GATEWAY_IP.octets();
        Ipv4Addr::new(a, b, c, POOL_FIRST + slot)
    }

    fn find(&self, client: [u8; 6]) -> Option<Ipv4Addr> {
        self.held
            .iter()
            .find(|(m, _)| *m == client)
            .map(|&(_, s)| Self::address(s))
    }

    /// The client's address, taking the least recently used one when none is free.
    fn take(&mut self, client: [u8; 6]) -> Ipv4Addr {
        let slot = if let Some(at) = self.held.iter().position(|(m, _)| *m == client) {
            self.held.remove(at).1
        } else if self.held.len() < crate::limits::LEASES {
            u8::try_from(self.held.len()).unwrap_or(0)
        } else {
            self.held.remove(0).1
        };
        self.held.push((client, slot));
        Self::address(slot)
    }
}

/// A reply to send: destination MAC, destination IP, DHCP message.
pub(crate) struct Reply {
    pub dst_mac: [u8; 6],
    pub dst: Ipv4Addr,
    pub message: Vec<u8>,
}

/// Serves one message from a client whose frame came from `frame_src`. `None`: malformed, not for us, or a type
/// that gets no answer.
pub(crate) fn serve(leases: &mut Leases, frame_src: [u8; 6], m: &[u8]) -> Option<Reply> {
    if m.len() < 240 || m[0] != 1 || m[1] != 1 || m[2] != 6 || m[236..240] != COOKIE {
        return None;
    }
    let client = mac(m, 28);
    // A client speaks for itself only; relayed messages are not expected on this network.
    if client != frame_src || be32(m, 24) != 0 {
        return None;
    }
    let (mut kind, mut requested, mut server) = (None, None, None);
    let mut o = &m[240..];
    // Each step consumes at least one byte of a message no longer than a datagram.
    while let Some(&code) = o.first() {
        match code {
            0 => o = &o[1..],
            255 => break,
            _ => {
                let len = usize::from(*o.get(1)?);
                let value = o.get(2..2 + len)?;
                match (code, len) {
                    (53, 1) => kind = Some(value[0]),
                    (50, 4) => requested = Some(ip4(value, 0)),
                    (54, 4) => server = Some(ip4(value, 0)),
                    _ => {}
                }
                o = &o[2 + len..];
            }
        }
    }
    let ciaddr = ip4(m, 12);
    let (reply, address) = match kind? {
        DISCOVER => (OFFER, leases.take(client)),
        REQUEST => {
            if server.is_some_and(|s| s != GATEWAY_IP) {
                return None;
            }
            let wanted = requested.unwrap_or(ciaddr);
            let same_net = wanted.octets()[..3] == GATEWAY_IP.octets()[..3];
            match leases.find(client) {
                Some(held) if held == wanted => (ACK, leases.take(client)),
                Some(_) => (NAK, Ipv4Addr::UNSPECIFIED),
                None if !same_net => (NAK, Ipv4Addr::UNSPECIFIED),
                // No record of the client: stay silent (RFC 2131 section 4.3.2).
                None => return None,
            }
        }
        _ => return None,
    };

    let mut r = vec![0u8; 240];
    r[0] = 2;
    r[1] = 1;
    r[2] = 6;
    r[4..8].copy_from_slice(&m[4..8]);
    r[10..12].copy_from_slice(&m[10..12]);
    if reply == ACK {
        r[12..16].copy_from_slice(&m[12..16]);
    }
    r[16..20].copy_from_slice(&address.octets());
    r[28..44].copy_from_slice(&m[28..44]);
    r[236..240].copy_from_slice(&COOKIE);
    let mut option = |code: u8, value: &[u8]| {
        r.push(code);
        r.push(u8::try_from(value.len()).unwrap_or(0));
        r.extend_from_slice(value);
    };
    option(53, &[reply]);
    option(54, &GATEWAY_IP.octets());
    if reply != NAK {
        option(51, &LEASE_SECS.to_be_bytes());
        option(1, &[255, 255, 255, 0]);
        option(3, &GATEWAY_IP.octets());
        option(6, &DNS_IP.octets());
    }
    r.push(255);
    r.resize(r.len().max(300), 0);

    // Where to send it (RFC 2131 section 4.1).
    let broadcast = m[10] & 0x80 != 0;
    let (dst_mac, dst) = if reply == NAK {
        (crate::wire::BROADCAST, Ipv4Addr::BROADCAST)
    } else if !ciaddr.is_unspecified() {
        (client, ciaddr)
    } else if broadcast {
        (crate::wire::BROADCAST, Ipv4Addr::BROADCAST)
    } else {
        (client, address)
    };
    Some(Reply {
        dst_mac,
        dst,
        message: r,
    })
}
