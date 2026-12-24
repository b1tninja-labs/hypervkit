//! What the SCSI commands return.

/// The smallest sector size: a host whose largest transfer is under it is refused.
pub const BLOCK_LEN: u32 = 512;

/// Fixed-format sense data: key, additional sense code and qualifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sense {
    /// Sense key.
    pub key: u8,
    /// Additional sense code.
    pub asc: u8,
    /// Its qualifier.
    pub ascq: u8,
}

/// The standard INQUIRY data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inquiry {
    /// Peripheral qualifier; 0 is connected.
    pub qualifier: u8,
    /// Peripheral device type; 0 is a disk.
    pub device_type: u8,
    /// Vendor identification.
    pub vendor: [u8; 8],
    /// Product identification.
    pub product: [u8; 16],
    /// Product revision.
    pub revision: [u8; 4],
}

impl Inquiry {
    /// Parses the first 36 bytes.
    #[must_use]
    pub fn parse(data: &[u8]) -> Option<Self> {
        let d = data.get(..36)?;
        Some(Self {
            qualifier: d[0] >> 5,
            device_type: d[0] & 0x1f,
            vendor: d[8..16].try_into().ok()?,
            product: d[16..32].try_into().ok()?,
            revision: d[32..36].try_into().ok()?,
        })
    }
}

/// What READ CAPACITY returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    /// The last block.
    pub last_lba: u64,
    /// Bytes per block.
    pub block_len: u32,
}

impl Capacity {
    /// Parses the 8 bytes of READ CAPACITY(10). A last block of `0xffff_ffff` means the disk is larger than that
    /// command can say; ask with READ CAPACITY(16).
    #[must_use]
    pub fn parse_10(data: &[u8]) -> Option<Self> {
        let d: [u8; 8] = data.get(..8)?.try_into().ok()?;
        Some(Self {
            last_lba: u64::from(u32::from_be_bytes([d[0], d[1], d[2], d[3]])),
            block_len: u32::from_be_bytes([d[4], d[5], d[6], d[7]]),
        })
    }

    /// Parses the first 12 bytes of READ CAPACITY(16).
    #[must_use]
    pub fn parse_16(data: &[u8]) -> Option<Self> {
        let d: [u8; 12] = data.get(..12)?.try_into().ok()?;
        let (lba, len) = d.split_at(8);
        Some(Self {
            last_lba: u64::from_be_bytes(lba.try_into().ok()?),
            block_len: u32::from_be_bytes(len.try_into().ok()?),
        })
    }
}
