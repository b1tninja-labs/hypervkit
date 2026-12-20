use super::{IcError, IcProfile};

/// Message type of every KVP message.
pub const MESSAGE_TYPE: u16 = 2;
/// Fixed payload size.
pub const PAYLOAD_SIZE: usize = 0xa14;
/// Key buffer size in bytes.
pub const KEY_BYTES: usize = 0x200;
/// Value buffer size in bytes.
pub const VALUE_BYTES: usize = 0x800;
/// Highest pool number plus one.
pub const POOL_COUNT: u8 = 4;
/// UTF-16 string value.
pub const TYPE_STRING: u32 = 1;
/// The other string type the validator accepts.
pub const TYPE_EXPAND_STRING: u32 = 2;
/// 32-bit unsigned integer, size 4.
pub const TYPE_DWORD: u32 = 4;
/// 64-bit unsigned integer, size 8.
pub const TYPE_QWORD: u32 = 11;

/// How long the host waits for the answer to an enumerate: 750 ms (`0x2ee`; from decompile, no Windows guest run:
/// `docs/ic-host-side-ghidra-2026-12-20.md` section 4.4). A policy value; no codec reads a clock.
pub const HOST_ENUMERATE_TIMEOUT_MS: u64 = 750;
/// How long the host waits for the answer to a set or delete: 2 000 ms (same source).
pub const HOST_SET_DELETE_TIMEOUT_MS: u64 = 2_000;

/// Operations seen host to guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Get a key (0). **Linux/unconfirmed**: the number and the layout come from memory of public Linux headers; the
    /// operation was not seen in either direction in the recorded notes. The Windows guest does not implement it: an
    /// operation outside 1 to 5 ends in an invalid-argument error and no reply (confirmed by decompile,
    /// `docs/ghidra-icsvc-findings.md` section 7), see [`Operation::is_answered_by`].
    Get,
    /// Set a key (1).
    Set,
    /// Delete a key (2).
    Delete,
    /// Ask for the item at an index (3).
    Enumerate,
    /// Any other value.
    Other(u8),
}

impl Operation {
    const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Get,
            1 => Self::Set,
            2 => Self::Delete,
            3 => Self::Enumerate,
            o => Self::Other(o),
        }
    }
}

/// A parsed enumerate reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumerateReply {
    /// Item index.
    pub index: u32,
    /// Value type.
    pub value_type: u32,
    /// Key bytes (UTF-16LE, NUL-terminated).
    pub key: Vec<u8>,
    /// Value bytes.
    pub value: Vec<u8>,
}

/// The pools the host sets or deletes in (0 and 3).
#[must_use]
pub const fn is_settable_pool(pool: u8) -> bool {
    pool == 0 || pool == 3
}

fn is_nul_terminated_utf16(text: &[u8], max: usize) -> bool {
    if text.len() < 2 || text.len() > max || text.len() % 2 != 0 {
        return false;
    }
    let (body, term) = text.split_at(text.len() - 2);
    term == [0, 0] && body.chunks_exact(2).all(|c| c != [0, 0])
}

/// The host's validator: type 1 or 2 is an even-sized NUL-terminated UTF-16 string of 2 to 0x800 bytes with no
/// earlier NUL; type 4 needs size 4; type 11 needs size 8; any other type is refused.
#[must_use]
pub fn is_valid_value(value_type: u32, value: &[u8]) -> bool {
    match value_type {
        TYPE_STRING | TYPE_EXPAND_STRING => is_nul_terminated_utf16(value, VALUE_BYTES),
        TYPE_DWORD => value.len() == 4,
        TYPE_QWORD => value.len() == 8,
        _ => false,
    }
}

/// A key is a NUL-terminated UTF-16 string of 4 to 0x200 bytes.
#[must_use]
pub fn is_valid_key(key: &[u8]) -> bool {
    key.len() >= 4 && is_nul_terminated_utf16(key, KEY_BYTES)
}

/// Encodes text as UTF-16LE with a terminating NUL.
#[must_use]
pub fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Builds a set request: type +4, key size +8, value size +0xc, key +0x10, value +0x210.
///
/// # Errors
/// [`IcError::Invalid`] for a pool, key or value the host would not send.
pub fn build_set(pool: u8, value_type: u32, key: &[u8], value: &[u8]) -> Result<Vec<u8>, IcError> {
    if !is_settable_pool(pool) || !is_valid_key(key) || !is_valid_value(value_type, value) {
        return Err(IcError::Invalid);
    }
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[0] = 1;
    p[1] = pool;
    p[4..8].copy_from_slice(&value_type.to_le_bytes());
    // Key and value sizes are validated above (at most 0x200 and 0x800).
    p[8..12].copy_from_slice(&(key.len() as u32).to_le_bytes());
    p[12..16].copy_from_slice(&(value.len() as u32).to_le_bytes());
    p[0x10..0x10 + key.len()].copy_from_slice(key);
    p[0x210..0x210 + value.len()].copy_from_slice(value);
    Ok(p)
}

/// Builds a delete request (key size at +4, key at +8; padding to the fixed size is an assumption of the C#).
///
/// # Errors
/// [`IcError::Invalid`] for a pool or key the host would not send.
pub fn build_delete(pool: u8, key: &[u8]) -> Result<Vec<u8>, IcError> {
    if !is_settable_pool(pool) || !is_valid_key(key) {
        return Err(IcError::Invalid);
    }
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[0] = 2;
    p[1] = pool;
    p[4..8].copy_from_slice(&(key.len() as u32).to_le_bytes());
    p[8..8 + key.len()].copy_from_slice(key);
    Ok(p)
}

/// Builds an enumerate request for the item at `index` (pools 0 to 3).
///
/// # Errors
/// [`IcError::Invalid`] for a pool of 4 or more.
pub fn build_enumerate(pool: u8, index: u32) -> Result<Vec<u8>, IcError> {
    if pool >= POOL_COUNT {
        return Err(IcError::Invalid);
    }
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[0] = 3;
    p[1] = pool;
    p[4..8].copy_from_slice(&index.to_le_bytes());
    Ok(p)
}

/// The operation and pool of a request.
///
/// # Errors
/// [`IcError::SizeMismatch`] unless the payload is the fixed size; [`IcError::Invalid`] for a pool of 4 or more.
pub fn read_request_header(payload: &[u8]) -> Result<(Operation, u8), IcError> {
    if payload.len() != PAYLOAD_SIZE {
        return Err(IcError::SizeMismatch);
    }
    if payload[1] >= POOL_COUNT {
        return Err(IcError::Invalid);
    }
    Ok((Operation::from_u8(payload[0]), payload[1]))
}

/// Parses an enumerate reply (index +4, type +8, key size +0xc, value size +0x10, key +0x14, value +0x214) and
/// re-validates it as the host does. The status 0x80070103 in the packet header, not the payload, ends the list.
///
/// # Errors
/// [`IcError::SizeMismatch`] or [`IcError::Invalid`].
pub fn parse_enumerate_reply(payload: &[u8]) -> Result<EnumerateReply, IcError> {
    if payload.len() != PAYLOAD_SIZE {
        return Err(IcError::SizeMismatch);
    }
    let u32at =
        |i: usize| u32::from_le_bytes([payload[i], payload[i + 1], payload[i + 2], payload[i + 3]]);
    let key_size = u32at(0xc) as usize;
    let value_size = u32at(0x10) as usize;
    if !(4..=KEY_BYTES).contains(&key_size) || value_size > VALUE_BYTES {
        return Err(IcError::Invalid);
    }
    let value_type = u32at(8);
    let key = &payload[0x14..0x14 + key_size];
    let value = &payload[0x214..0x214 + value_size];
    if !is_valid_key(key) || !is_valid_value(value_type, value) {
        return Err(IcError::Invalid);
    }
    Ok(EnumerateReply {
        index: u32at(4),
        value_type,
        key: key.to_vec(),
        value: value.to_vec(),
    })
}

/// Status of the packet header when an enumeration has no item at the index (recorded: `0x80070103`).
pub const STATUS_NO_MORE_ITEMS: u32 = 0x8007_0103;
/// Status of a successful reply. Unconfirmed for KVP replies; zero is the status the recorded requests and the
/// recorded heartbeat reply carry.
pub const STATUS_OK: u32 = 0;
/// Status this module returns for a malformed request. **Chosen here, not observed**: `E_INVALIDARG`.
pub const STATUS_INVALID: u32 = 0x8007_0057;
/// Status this module returns when a key is not present. **Chosen here, not observed**:
/// `HRESULT_FROM_WIN32(ERROR_NOT_FOUND)`.
pub const STATUS_NOT_FOUND: u32 = 0x8007_0490;

/// A parsed set request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetRequest {
    /// Pool number (0 to 3).
    pub pool: u8,
    /// Value type.
    pub value_type: u32,
    /// Key bytes (UTF-16LE, NUL-terminated).
    pub key: Vec<u8>,
    /// Value bytes.
    pub value: Vec<u8>,
}

/// Parses a set request (type +4, key size +8, value size +0xc, key +0x10, value +0x210) and validates key and
/// value as the host does. The pool restriction of the host (0 and 3) is **not** applied here.
///
/// # Errors
/// [`IcError::SizeMismatch`] unless the payload is the fixed size; [`IcError::Invalid`] for a bad pool, key or value.
pub fn parse_set(payload: &[u8]) -> Result<SetRequest, IcError> {
    let (op, pool) = read_request_header(payload)?;
    if op != Operation::Set {
        return Err(IcError::Invalid);
    }
    let u32at =
        |i: usize| u32::from_le_bytes([payload[i], payload[i + 1], payload[i + 2], payload[i + 3]]);
    let key_size = u32at(8) as usize;
    let value_size = u32at(0xc) as usize;
    if !(4..=KEY_BYTES).contains(&key_size) || value_size > VALUE_BYTES {
        return Err(IcError::Invalid);
    }
    let value_type = u32at(4);
    let key = &payload[0x10..0x10 + key_size];
    let value = &payload[0x210..0x210 + value_size];
    if !is_valid_key(key) || !is_valid_value(value_type, value) {
        return Err(IcError::Invalid);
    }
    Ok(SetRequest {
        pool,
        value_type,
        key: key.to_vec(),
        value: value.to_vec(),
    })
}

/// Parses a delete request (key size +4, key +8) or, **unconfirmed**, a get request laid out the same way, and
/// returns the pool and key. `expect` is [`Operation::Delete`] or [`Operation::Get`].
///
/// # Errors
/// [`IcError::SizeMismatch`] unless the payload is the fixed size; [`IcError::Invalid`] for a wrong operation, bad
/// pool or bad key.
pub fn parse_key_only(payload: &[u8], expect: Operation) -> Result<(u8, Vec<u8>), IcError> {
    let (op, pool) = read_request_header(payload)?;
    if op != expect || !matches!(expect, Operation::Delete | Operation::Get) {
        return Err(IcError::Invalid);
    }
    let key_size = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    if !(4..=KEY_BYTES).contains(&key_size) {
        return Err(IcError::Invalid);
    }
    let key = &payload[8..8 + key_size];
    if !is_valid_key(key) {
        return Err(IcError::Invalid);
    }
    Ok((pool, key.to_vec()))
}

impl Operation {
    /// True when a guest of `profile` is expected to answer this operation. The Windows guest answers 1 (set), 2 (delete)
    /// and 3 (enumerate) from its registry-backed store and never operation 0 (findings section 7, confirmed by
    /// decompile); the Linux profile keeps every operation this module knows.
    #[must_use]
    pub const fn is_answered_by(self, profile: IcProfile) -> bool {
        match profile {
            IcProfile::LinuxObserved => !matches!(self, Self::Other(_)),
            IcProfile::WindowsShaped => matches!(self, Self::Set | Self::Delete | Self::Enumerate),
        }
    }
}

/// Builds a get request for `profile`: the [`build_get`] bytes for [`IcProfile::LinuxObserved`]; never for
/// [`IcProfile::WindowsShaped`], whose guest has no get operation (findings section 7).
///
/// # Errors
/// As [`build_get`]; [`IcError::Invalid`] for the Windows profile.
pub fn build_get_for(profile: IcProfile, pool: u8, key: &[u8]) -> Result<Vec<u8>, IcError> {
    if !Operation::Get.is_answered_by(profile) {
        return Err(IcError::Invalid);
    }
    build_get(pool, key)
}

/// Builds a get request. **Linux/unconfirmed**: operation 0, pool at +1, key size at +4, key at +8, the delete layout; no
/// get message appears in the recorded notes.
///
/// # Errors
/// [`IcError::Invalid`] for a pool of 4 or more or a bad key.
pub fn build_get(pool: u8, key: &[u8]) -> Result<Vec<u8>, IcError> {
    if pool >= POOL_COUNT || !is_valid_key(key) {
        return Err(IcError::Invalid);
    }
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[1] = pool;
    p[4..8].copy_from_slice(&(key.len() as u32).to_le_bytes());
    p[8..8 + key.len()].copy_from_slice(key);
    Ok(p)
}

/// Builds an enumerate reply payload (index +4, type +8, key size +0xc, value size +0x10, key +0x14, value
/// +0x214: the recorded layout). Bytes 0..4 are zero; what the host-recorded guest reply puts there is not recorded.
///
/// # Errors
/// [`IcError::Invalid`] for a bad key or value.
pub fn build_enumerate_reply(
    index: u32,
    value_type: u32,
    key: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, IcError> {
    if !is_valid_key(key) || !is_valid_value(value_type, value) {
        return Err(IcError::Invalid);
    }
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[4..8].copy_from_slice(&index.to_le_bytes());
    p[8..12].copy_from_slice(&value_type.to_le_bytes());
    p[12..16].copy_from_slice(&(key.len() as u32).to_le_bytes());
    p[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    p[0x14..0x14 + key.len()].copy_from_slice(key);
    p[0x214..0x214 + value.len()].copy_from_slice(value);
    Ok(p)
}

/// A reply the store produced: the status for the packet header and the fixed-size payload to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvpReply {
    /// Header status ([`STATUS_OK`], [`STATUS_NO_MORE_ITEMS`], ...).
    pub status: u32,
    /// Payload, always [`PAYLOAD_SIZE`] bytes.
    pub payload: Vec<u8>,
}

impl KvpReply {
    fn status_only(status: u32, request: &[u8]) -> Self {
        // Unconfirmed: a set, delete or error reply echoes the request payload (the zero-filled fixed size when the
        // request had another size) and carries its answer in the header status only.
        let payload = if request.len() == PAYLOAD_SIZE {
            request.to_vec()
        } else {
            vec![0u8; PAYLOAD_SIZE]
        };
        Self { status, payload }
    }
}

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
    /// request (see [`build_get`]). A get reply uses the enumerate reply layout with index 0. Statuses other than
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
        negotiated: Option<&super::IcVersions>,
    ) -> Result<Vec<u8>, IcError> {
        let (h, payload) = super::parse_packet(packet, negotiated)?;
        if h.msg_type != MESSAGE_TYPE || h.is_reply() {
            return Err(IcError::Invalid);
        }
        let r = self.handle_request(payload);
        super::write_packet(&h.reply(PAYLOAD_SIZE as u16, r.status), &r.payload)
    }
}
