//! The host-side key-value pools.

#![allow(clippy::cast_possible_truncation)] // as in `proto`: the sizes are fixed wire sizes

#[cfg(doc)]
use crate::proto::kvp::{KEY_BYTES, VALUE_BYTES};
use crate::proto::kvp::{
    KvpReply, MESSAGE_TYPE, Operation, PAYLOAD_SIZE, POOL_COUNT, STATUS_INVALID,
    STATUS_NO_MORE_ITEMS, STATUS_NOT_FOUND, STATUS_OK, build_enumerate_reply, is_valid_key,
    is_valid_value, parse_key_only, parse_set, read_request_header,
};
use crate::proto::{IcError, IcVersions, parse_packet, write_packet};

/// Most items one pool holds. A guest picks the keys, each up to [`KEY_BYTES`] plus [`VALUE_BYTES`] of value, so
/// without a bound it could grow the host's store for ever; a set beyond this for a new key is refused as
/// [`IcError::Invalid`] (replacing an existing key is always allowed). **Chosen here**, not observed.
pub const MAX_ITEMS_PER_POOL: usize = 1024;

/// One stored item: value type and value bytes.
type Item = (u32, Vec<u8>);

/// Host-side key-value pools: four maps from key bytes (UTF-16LE, NUL-terminated) to a typed value. Pure data; the
/// wire layouts are in this module. Enumeration order is the sorted key order, **chosen here**, not observed.
#[derive(Clone, Debug, Default)]
pub struct KvpStore {
    pools: [std::collections::BTreeMap<Vec<u8>, Item>; POOL_COUNT as usize],
}

impl KvpStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an item; returns true when the key was new.
    ///
    /// # Errors
    /// [`IcError::Invalid`] for a pool of 4 or more, a bad key or a bad value.
    pub fn set(
        &mut self,
        pool: u8,
        value_type: u32,
        key: &[u8],
        value: &[u8],
    ) -> Result<bool, IcError> {
        if pool >= POOL_COUNT || !is_valid_key(key) || !is_valid_value(value_type, value) {
            return Err(IcError::Invalid);
        }
        let items = &self.pools[usize::from(pool)];
        if items.len() >= MAX_ITEMS_PER_POOL && !items.contains_key(key) {
            return Err(IcError::Invalid);
        }
        Ok(self.pools[usize::from(pool)]
            .insert(key.to_vec(), (value_type, value.to_vec()))
            .is_none())
    }

    /// The item stored under `key`, if any.
    #[must_use]
    pub fn get(&self, pool: u8, key: &[u8]) -> Option<(u32, &[u8])> {
        self.pools
            .get(usize::from(pool))?
            .get(key)
            .map(|(t, v)| (*t, v.as_slice()))
    }

    /// Removes an item; true when it existed.
    pub fn delete(&mut self, pool: u8, key: &[u8]) -> bool {
        self.pools
            .get_mut(usize::from(pool))
            .is_some_and(|m| m.remove(key).is_some())
    }

    /// The item at `index` in key order.
    #[must_use]
    pub fn enumerate(&self, pool: u8, index: u32) -> Option<(&[u8], u32, &[u8])> {
        self.pools
            .get(usize::from(pool))?
            .iter()
            .nth(index as usize)
            .map(|(k, (t, v))| (k.as_slice(), *t, v.as_slice()))
    }

    /// Number of items in a pool (0 for a pool of 4 or more).
    #[must_use]
    pub fn len(&self, pool: u8) -> usize {
        self.pools
            .get(usize::from(pool))
            .map_or(0, std::collections::BTreeMap::len)
    }

    /// True when no pool holds an item.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pools.iter().all(std::collections::BTreeMap::is_empty)
    }

    /// Applies one KVP request payload and returns the reply to send.
    ///
    /// The set, delete and enumerate layouts are the recorded host-to-guest ones; **that a guest-initiated request
    /// uses the same layouts is unconfirmed** (no guest-initiated KVP operation was recovered; the decompiled Windows
    /// guest never originates one, findings section 7, so serving them is a Linux/unconfirmed behaviour), as is the get
    /// request (see [`kvp::build_get`](crate::proto::kvp::build_get)). A get reply uses the enumerate reply layout with index 0. Statuses other than
    /// [`STATUS_NO_MORE_ITEMS`] are chosen here.
    pub fn handle_request(&mut self, payload: &[u8]) -> KvpReply {
        let Ok((op, pool)) = read_request_header(payload) else {
            return KvpReply::status_only(STATUS_INVALID, payload);
        };
        match op {
            Operation::Set => match parse_set(payload) {
                Ok(r) => match self.set(r.pool, r.value_type, &r.key, &r.value) {
                    Ok(_) => KvpReply::status_only(STATUS_OK, payload),
                    Err(_) => KvpReply::status_only(STATUS_INVALID, payload),
                },
                Err(_) => KvpReply::status_only(STATUS_INVALID, payload),
            },
            Operation::Delete => match parse_key_only(payload, Operation::Delete) {
                Ok((pool, key)) if self.delete(pool, &key) => {
                    KvpReply::status_only(STATUS_OK, payload)
                }
                Ok(_) => KvpReply::status_only(STATUS_NOT_FOUND, payload),
                Err(_) => KvpReply::status_only(STATUS_INVALID, payload),
            },
            Operation::Get => match parse_key_only(payload, Operation::Get) {
                Ok((pool, key)) => match self.get(pool, &key) {
                    Some((t, v)) => build_enumerate_reply(0, t, &key, v).map_or_else(
                        |_| KvpReply::status_only(STATUS_INVALID, payload),
                        |p| KvpReply {
                            status: STATUS_OK,
                            payload: p,
                        },
                    ),
                    None => KvpReply::status_only(STATUS_NOT_FOUND, payload),
                },
                Err(_) => KvpReply::status_only(STATUS_INVALID, payload),
            },
            Operation::Enumerate => {
                let index = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
                match self.enumerate(pool, index) {
                    Some((k, t, v)) => build_enumerate_reply(index, t, k, v).map_or_else(
                        |_| KvpReply::status_only(STATUS_INVALID, payload),
                        |p| KvpReply {
                            status: STATUS_OK,
                            payload: p,
                        },
                    ),
                    None => KvpReply::status_only(STATUS_NO_MORE_ITEMS, payload),
                }
            }
            Operation::Other(_) => KvpReply::status_only(STATUS_INVALID, payload),
        }
    }

    /// Wraps [`Self::handle_request`] for a whole request packet: the reply header (same versions, type and
    /// transaction id, reply flags) followed by the reply payload.
    ///
    /// # Errors
    /// [`IcError`] when the packet does not parse, is not a KVP request, or is a reply.
    pub fn handle_packet(
        &mut self,
        packet: &[u8],
        negotiated: Option<&IcVersions>,
    ) -> Result<Vec<u8>, IcError> {
        let (h, payload) = parse_packet(packet, negotiated)?;
        if h.msg_type != MESSAGE_TYPE || h.is_reply() {
            return Err(IcError::Invalid);
        }
        let r = self.handle_request(payload);
        write_packet(&h.reply(PAYLOAD_SIZE as u16, r.status), &r.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{IcHeader, kvp};

    #[test]
    fn kvp_store_set_get_delete_enumerate() {
        let mut s = KvpStore::new();
        assert!(s.is_empty());
        let (ka, kb) = (kvp::utf16z("a"), kvp::utf16z("b"));
        let (va, vb) = (kvp::utf16z("one"), kvp::utf16z("two"));
        assert_eq!(s.set(1, 1, &kb, &vb), Ok(true));
        assert_eq!(s.set(1, 1, &ka, &va), Ok(true));
        assert_eq!(s.set(1, 1, &ka, &vb), Ok(false), "replace");
        assert_eq!(s.set(4, 1, &ka, &va), Err(IcError::Invalid));
        assert_eq!(s.len(1), 2);
        assert_eq!(s.len(0), 0);
        assert_eq!(s.get(1, &ka), Some((1, &vb[..])));
        assert_eq!(s.get(0, &ka), None);
        // Sorted key order (chosen here): a then b.
        assert_eq!(s.enumerate(1, 0).map(|e| e.0.to_vec()), Some(ka.clone()));
        assert_eq!(s.enumerate(1, 1).map(|e| e.0.to_vec()), Some(kb.clone()));
        assert_eq!(s.enumerate(1, 2), None);
        assert!(s.delete(1, &ka));
        assert!(!s.delete(1, &ka));
        assert!(!s.delete(9, &ka));
        assert_eq!(s.len(1), 1);
    }

    #[test]
    fn kvp_store_handles_requests_into_replies() {
        let mut s = KvpStore::new();
        let k = kvp::utf16z("Key");
        let v = kvp::utf16z("Val");
        let set = kvp::build_set(3, kvp::TYPE_STRING, &k, &v).unwrap();
        let r = s.handle_request(&set);
        assert_eq!(
            (r.status, r.payload.len()),
            (kvp::STATUS_OK, kvp::PAYLOAD_SIZE)
        );
        assert_eq!(s.get(3, &k), Some((1, &v[..])));

        let en = s.handle_request(&kvp::build_enumerate(3, 0).unwrap());
        assert_eq!(en.status, kvp::STATUS_OK);
        let parsed = kvp::parse_enumerate_reply(&en.payload).unwrap();
        assert_eq!(
            (parsed.index, parsed.key, parsed.value),
            (0, k.clone(), v.clone())
        );
        let end = s.handle_request(&kvp::build_enumerate(3, 1).unwrap());
        assert_eq!(end.status, kvp::STATUS_NO_MORE_ITEMS);

        let get = s.handle_request(&kvp::build_get(3, &k).unwrap());
        assert_eq!(get.status, kvp::STATUS_OK);
        assert_eq!(kvp::parse_enumerate_reply(&get.payload).unwrap().value, v);
        let miss = s.handle_request(&kvp::build_get(3, &kvp::utf16z("Nope")).unwrap());
        assert_eq!(miss.status, kvp::STATUS_NOT_FOUND);

        let del = s.handle_request(&kvp::build_delete(3, &k).unwrap());
        assert_eq!(del.status, kvp::STATUS_OK);
        let again = s.handle_request(&kvp::build_delete(3, &k).unwrap());
        assert_eq!(again.status, kvp::STATUS_NOT_FOUND);
        assert!(s.is_empty());

        assert_eq!(s.handle_request(&[1, 2, 3]).status, kvp::STATUS_INVALID);
        let mut unk = vec![0u8; kvp::PAYLOAD_SIZE];
        unk[0] = 77;
        assert_eq!(s.handle_request(&unk).status, kvp::STATUS_INVALID);
    }

    #[test]
    fn kvp_store_packet_reply_carries_header_fields() {
        let mut s = KvpStore::new();
        let payload = kvp::build_enumerate(0, 0).unwrap();
        let h = IcHeader::request(kvp::MESSAGE_TYPE, kvp::PAYLOAD_SIZE as u16, 42);
        let packet = write_packet(&h, &payload).unwrap();
        let reply = s.handle_packet(&packet, None).unwrap();
        let (rh, rp) = parse_packet(&reply, None).unwrap();
        assert!(rh.is_reply());
        assert_eq!(
            (rh.transaction_id, rh.status),
            (42, kvp::STATUS_NO_MORE_ITEMS)
        );
        assert_eq!(rp.len(), kvp::PAYLOAD_SIZE);
        // A reply is not a request.
        assert_eq!(s.handle_packet(&reply, None), Err(IcError::Invalid));
        let hb = write_packet(&IcHeader::request(1, 1, 1), &[0]).unwrap();
        assert_eq!(s.handle_packet(&hb, None), Err(IcError::Invalid));
    }
}
