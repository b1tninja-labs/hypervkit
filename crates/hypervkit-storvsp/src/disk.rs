//! A read-only SCSI disk behind [`StorProfile::WindowsShaped`], and behind [`StorProfile::LinuxObserved`] with
//! [`super::StorVsp::with_linux_disk`]: the `EXECUTE_SRB` commands the Windows storage stack sends to a newly enumerated
//! disk, answered from a [`BlockBackend`].
//!
//! Every command, CDB layout and response byte comes from `docs/ghidra-disk-identity-findings.md` section 8 and
//! `docs/ghidra-scsi-boot-findings.md` (both read from decompiles of `storport`, `classpnp`, `disk` and `partmgr`;
//! **no Windows guest has run against this**). The SRB framing (type 9 GPA-direct for data, type 6 for none, the
//! completion of the crate root, the 18-byte fixed sense) is that of [`super::check_condition_completion`] and
//! [`super::answer_srb_for`]. Anything the documents leave open is marked **unconfirmed** below.
//!
//! # Addressing
//!
//! The disk is at path 0, target 0, LUN 0 (offsets 17 to 19 of the `vstor_packet` all zero; **unconfirmed** that
//! Windows scans that address first, but it scans every path 0 to 7 and target 0 to 1). A command for any other
//! address is answered exactly as the absent target of [`super::answer_srb_for`] answers it (INQUIRY `7F`, an empty
//! REPORT LUNS, `0x20` for the rest), so the disk does not appear 16 times.
//!
//! # Commands
//!
//! | Opcode | Answer |
//! |---|---|
//! | `A0` REPORT LUNS | 16 bytes: list length 8, 4 reserved, LUN 0 (8 zero bytes). Select report 0 or 2; an allocation length under 16 is `24h` (SPC, from memory: **unconfirmed**) |
//! | `12` INQUIRY | standard: 36 bytes, peripheral qualifier 0 type 0, not removable, version `05`, response format 2, additional length `1F`; VPD `00`, `80`, `83`, `B1`. Page `89` is **not** implemented (only requested when page `00` lists it); any other page and the obsolete CMDDT bit are `24h` |
//! | `25` READ CAPACITY(10) | 8 bytes, `u32` last LBA (`FFFFFFFF` when the last LBA does not fit) and block length 512; a non-zero LBA or PMI is `24h` (**unconfirmed**) |
//! | `9E`/`10` READ CAPACITY(16) | 32 bytes cut to the allocation length: `u64` last LBA, `u32` 512, the rest zero (**unconfirmed**: the document asks for only 12) |
//! | `1A` MODE SENSE(6), `5A` MODE SENSE(10) | the bare header with device-specific bit 7 (write protected) set. Page `3F` (subpage 0 or `FF`) only; the caching page `08` and page `1C` are `24h`, which the document says is survivable (section 5, boot findings 3.2). The page-control bits are ignored (**unconfirmed**) |
//! | `28` READ(10), `88` READ(16) | the data, written to the guest pages before the completion; RDPROTECT must be 0 |
//! | `0A`, `2A`, `8A`, `AA` WRITE | CHECK CONDITION, key 7 DATA PROTECT, ASC `27` ASCQ 0, **before anything else is looked at**: the backend is never asked to write |
//! | `00` TEST UNIT READY | GOOD, no data (section 8; the document found no TUR at attach, so a disk that is always ready is safe, section 4) |
//! | `35` SYNCHRONIZE CACHE(10), `91` SYNCHRONIZE CACHE(16) | GOOD, no data, and **no backend flush**: the disk is read-only, so there is nothing to make durable. The document lists only `35`; `91` is **unconfirmed** (the 16-byte form follows the large-disk flag only for VERIFY in the document) and answered the same way |
//! | `1B` START STOP UNIT | GOOD, no data, nothing changes (the guest sends it only after NOT READY 04h/02h, which this disk never reports, section 4) |
//! | `1E` PREVENT ALLOW MEDIUM REMOVAL | GOOD, no data (the document allows GOOD or ILLEGAL REQUEST 24h; GOOD is chosen) |
//! | `2F` VERIFY(10), `8F` VERIFY(16) | GOOD, no data, **no media read**, after the LBA range is checked against the capacity (`21h` past the end; a zero count is GOOD). A BYTCHK field (byte 1 bits 2 and 1, from SBC from memory: **unconfirmed**) that is not 0 would need a data-out comparison this disk does not do and is `24h` |
//! | `15` MODE SELECT(6), `55` MODE SELECT(10) | CHECK CONDITION, key 5 ILLEGAL REQUEST, ASC `20`. The document calls MODE SELECT optional (low confidence) and only the write-cache toggle sends one; the answer is **unconfirmed** beyond "unsupported opcode is final" |
//! | anything else | CHECK CONDITION, key 5 ILLEGAL REQUEST, ASC `20` (the document allows `20h` or `24h`). That includes READ(6) `08` and READ(12) `A8`, which the document's table does not list |
//!
//! Decided against, on purpose: the caching page `08` and the failure-prediction page `1C` stay `24h` (the document
//! says both a minimal `08 12` page and a failure are survivable, section 5, and gives no layout for `1C`, so no page
//! bytes are invented); VPD `89` stays absent and unlisted in VPD `00` (the document requires it nowhere); no UNIT
//! ATTENTION is ever raised, because the document says the guest does not expect one at first access and a responder
//! should raise one only when a state really changed (section 4).
//!
//! A CDB shorter than its opcode needs, a transfer whose bytes do not equal the request's `data_transfer_length`, one
//! above the negotiated `max_transfer_bytes` and an RDPROTECT field are ILLEGAL REQUEST `24h`; an LBA range past the end
//! of the disk is ILLEGAL REQUEST `21h`; a backend read error is MEDIUM ERROR `11h` (**unconfirmed** which key the guest
//! should see: the document says medium errors are never retried and hardware errors are).
//!
//! # Identity
//!
//! Everything the guest keeps to recognise the disk comes from the configured `disk_id` and from three constants, never
//! from a host path: the INQUIRY vendor [`VENDOR`], product [`PRODUCT`] and revision [`REVISION`] (**chosen here**; the
//! document only needs them constant), the VPD `80` serial (the 16 id bytes as 32 upper-case hexadecimal digits) and one
//! VPD `83` designator: association 0, type 3 (NAA), 8 bytes whose first nibble is 3 (locally assigned, **unconfirmed**
//! layout from memory of SPC) and whose other 60 bits are the first 8 id bytes. The document names `01 03 00 08 <8 bytes>`
//! for it; the designator's first byte `01` is code set 1 (binary), which the NAA type is. The preference order the guest
//! applies among designators is open in the document (section 1.2). The id is the caller's to keep stable across runs.
//!
//! # Bounds
//!
//! A READ allocates its bytes only after they have been checked against the `max_transfer_bytes` of the responder
//! (at most [`super::MAX_TRANSFER_BYTES_LIMIT`], 8 MiB) and against `data_transfer_length`; every other answer is under
//! 64 bytes. The guest's page-frame array is read only inside the packet. No input panics.

use hypervkit_blk::BlockBackend;
use hypervkit_vmbus::probe::Reply;
use hypervkit_vmbus_protocol::packet::PacketKind;

use super::{
    GuestWrite, PAGE, StorProfile, answer_srb_for, check_condition_reply, dma_plan, le16, le32,
    le64,
};
use hypervkit_storvsc_protocol::{SRB_SUCCESS, completion, op};

/// INQUIRY vendor identification (8 bytes). **Chosen**; constant across runs on purpose.
pub const VENDOR: [u8; 8] = *b"HVMKIT  ";
/// INQUIRY product identification (16 bytes). **Chosen**.
pub const PRODUCT: [u8; 16] = *b"VIRTUAL DISK    ";
/// INQUIRY product revision (4 bytes). **Chosen**.
pub const REVISION: [u8; 4] = *b"0001";

/// The only block length served.
pub const BLOCK_LEN: u32 = 512;

/// SCSI sense key ILLEGAL REQUEST.
pub const KEY_ILLEGAL_REQUEST: u8 = 5;
/// SCSI sense key MEDIUM ERROR.
pub const KEY_MEDIUM_ERROR: u8 = 3;
/// SCSI sense key DATA PROTECT.
pub const KEY_DATA_PROTECT: u8 = 7;

/// A disk the responder cannot serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskError {
    /// The backend has no sectors: READ CAPACITY cannot express an empty disk.
    Empty,
}

impl std::fmt::Display for DiskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("the disk backend has no sectors"),
        }
    }
}

impl std::error::Error for DiskError {}

/// Counters of one disk. All saturate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskStats {
    /// Commands addressed to the disk.
    pub commands: u64,
    /// READ commands that transferred data.
    pub reads: u64,
    /// Bytes read from the backend.
    pub read_bytes: u64,
    /// WRITE commands refused with DATA PROTECT. None reached the backend.
    pub writes_refused: u64,
    /// CHECK CONDITION completions of any kind (writes included).
    pub check_conditions: u64,
    /// Backend read failures.
    pub backend_errors: u64,
    /// Commands for another path, target or LUN (answered as the absent target).
    pub other_address: u64,
}

/// A read-only disk: a backend, an id and counters.
pub struct ReadOnlyDisk {
    backend: Box<dyn BlockBackend + Send>,
    disk_id: [u8; 16],
    sectors: u64,
    stats: DiskStats,
}

impl std::fmt::Debug for ReadOnlyDisk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOnlyDisk")
            .field("sectors", &self.sectors)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl ReadOnlyDisk {
    /// A disk over `backend`, identified by `disk_id`. The backend is only ever read.
    ///
    /// # Errors
    ///
    /// [`DiskError::Empty`] when the backend has no sectors.
    pub fn new(
        backend: Box<dyn BlockBackend + Send>,
        disk_id: [u8; 16],
    ) -> Result<Self, DiskError> {
        let sectors = backend.len_sectors();
        if sectors == 0 {
            return Err(DiskError::Empty);
        }
        Ok(Self {
            backend,
            disk_id,
            sectors,
            stats: DiskStats::default(),
        })
    }

    /// Capacity in 512-byte sectors, read once at construction.
    #[must_use]
    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// The counters so far.
    #[must_use]
    pub fn stats(&self) -> DiskStats {
        self.stats
    }

    /// The VPD `80` page: 32 upper-case hexadecimal digits of the id.
    #[must_use]
    pub fn vpd_serial(&self) -> Vec<u8> {
        let mut serial = Vec::with_capacity(32);
        for b in self.disk_id {
            serial.extend_from_slice(format!("{b:02X}").as_bytes());
        }
        let mut page = vec![0x00, 0x80, 0x00, 32];
        page.extend_from_slice(&serial);
        page
    }

    /// The VPD `83` page: one association-0 NAA designator (see the module notes; layout **unconfirmed**).
    #[must_use]
    pub fn vpd_device_id(&self) -> Vec<u8> {
        let mut naa = [0u8; 8];
        naa.copy_from_slice(&self.disk_id[..8]);
        naa[0] = 0x30 | (naa[0] & 0x0f);
        let mut page = vec![0x00, 0x83, 0x00, 12, 0x01, 0x03, 0x00, 8];
        page.extend_from_slice(&naa);
        page
    }
}

/// The 36-byte standard INQUIRY data.
#[must_use]
pub fn standard_inquiry() -> [u8; 36] {
    let mut d = [0u8; 36];
    d[2] = 0x05;
    d[3] = 0x02;
    d[4] = 0x1f;
    d[8..16].copy_from_slice(&VENDOR);
    d[16..32].copy_from_slice(&PRODUCT);
    d[32..36].copy_from_slice(&REVISION);
    d
}

/// VPD `00`: the supported pages, ascending.
#[must_use]
pub fn vpd_supported_pages() -> [u8; 8] {
    [0x00, 0x00, 0x00, 4, 0x00, 0x80, 0x83, 0xb1]
}

/// VPD `B1` (device characteristics): page length `3C` as the guest requires, everything else zero. Rotation rate 0 (not
/// reported) and a zero byte 8 (no zoned model, which the guest would test with mask `30`) are **unconfirmed** choices.
#[must_use]
pub fn vpd_device_characteristics() -> [u8; 64] {
    let mut d = [0u8; 64];
    d[1] = 0xb1;
    d[3] = 0x3c;
    d
}

/// The 16-byte REPORT LUNS reply: one LUN, number 0.
#[must_use]
pub fn report_luns_reply() -> [u8; 16] {
    let mut d = [0u8; 16];
    d[3] = 8;
    d
}

/// The 8-byte READ CAPACITY(10) reply for a disk of `sectors` sectors (at least 1).
#[must_use]
pub fn read_capacity_10(sectors: u64) -> [u8; 8] {
    let last = sectors.saturating_sub(1);
    let last = u32::try_from(last).unwrap_or(u32::MAX);
    let mut d = [0u8; 8];
    d[0..4].copy_from_slice(&last.to_be_bytes());
    d[4..8].copy_from_slice(&BLOCK_LEN.to_be_bytes());
    d
}

/// The 32-byte READ CAPACITY(16) reply.
#[must_use]
pub fn read_capacity_16(sectors: u64) -> [u8; 32] {
    let mut d = [0u8; 32];
    d[0..8].copy_from_slice(&sectors.saturating_sub(1).to_be_bytes());
    d[8..12].copy_from_slice(&BLOCK_LEN.to_be_bytes());
    d
}

/// One parsed `EXECUTE_SRB` packet.
struct Srb<'a> {
    packet: &'a [u8],
    kind: PacketKind,
    txid: u64,
    data_start: usize,
    vstor: &'a [u8],
}

impl<'a> Srb<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        let kind = PacketKind::from_raw(le16(packet, 0)?);
        if !matches!(kind, PacketKind::Inband | PacketKind::GpaDirect) {
            return None;
        }
        let data_start = usize::from(le16(packet, 2)?) * 8;
        let txid = le64(packet, 8)?;
        let vstor = packet.get(data_start..data_start.checked_add(super::VSTOR_PACKET_LEN)?)?;
        if le32(vstor, 0)? != op::EXECUTE_SRB {
            return None;
        }
        Some(Self {
            packet,
            kind,
            txid,
            data_start,
            vstor,
        })
    }

    fn cdb(&self) -> &'a [u8] {
        let len = usize::from(self.vstor[20]).min(16);
        &self.vstor[28..28 + len]
    }

    fn data_transfer_length(&self) -> u32 {
        le32(self.vstor, 24).unwrap_or(0)
    }

    fn at_disk(&self) -> bool {
        self.vstor[17..20] == [0, 0, 0]
    }

    /// The one validated page range of a type-9 packet as `(offset in first page, byte count)`; `None` for an in-band
    /// packet or a range the packet cannot back (count not 1, length above `cap`, offset of a page or more, frame
    /// array past the vstor packet).
    fn range(&self, cap: u32) -> Option<(u64, u64)> {
        if self.kind != PacketKind::GpaDirect || le32(self.packet, 20)? != 1 {
            return None;
        }
        let len = u64::from(le32(self.packet, 24)?);
        let offset = u64::from(le32(self.packet, 28)?);
        if len > u64::from(cap) || offset >= PAGE {
            return None;
        }
        let pages = len.checked_add(offset)?.div_ceil(PAGE);
        let array_end = pages.checked_mul(8)?.checked_add(32)?;
        if array_end > u64::try_from(self.data_start).ok()? {
            return None;
        }
        Some((offset, len))
    }

    fn success(&self, n: u64) -> Option<Reply> {
        Some(Reply {
            packet_type: PacketKind::Completion.raw(),
            flags: 0,
            transaction_id: self.txid,
            payload: completion(SRB_SUCCESS, u32::try_from(n).ok()?),
        })
    }
}

impl ReadOnlyDisk {
    // Both return an `Option` so a command arm can `return` them as its answer.
    #[allow(clippy::unnecessary_wraps)]
    fn check(&mut self, srb: &Srb<'_>, key: u8, asc: u8, ascq: u8) -> Option<Reply> {
        bump(&mut self.stats.check_conditions);
        Some(check_condition_reply(srb.txid, key, asc, ascq))
    }

    #[allow(clippy::unnecessary_wraps)]
    fn invalid_field(&mut self, srb: &Srb<'_>) -> Option<Reply> {
        self.check(srb, KEY_ILLEGAL_REQUEST, 0x24, 0)
    }

    fn read(
        &mut self,
        srb: &Srb<'_>,
        memory: &mut dyn GuestWrite,
        cap: u32,
        lba: u64,
        blocks: u64,
    ) -> Option<Reply> {
        if blocks == 0 {
            return srb.success(0);
        }
        match lba.checked_add(blocks) {
            Some(end) if end <= self.sectors => {}
            _ => return self.check(srb, KEY_ILLEGAL_REQUEST, 0x21, 0),
        }
        let bytes = blocks.checked_mul(u64::from(BLOCK_LEN))?;
        if bytes > u64::from(cap) || bytes != u64::from(srb.data_transfer_length()) {
            return self.invalid_field(srb);
        }
        let (offset, range_len) = srb.range(cap)?;
        if range_len < bytes {
            return None;
        }
        let plan = plan_for(srb, offset, bytes)?;
        let mut buf = vec![0u8; usize::try_from(bytes).ok()?];
        if self.backend.read(lba, &mut buf).is_err() {
            bump(&mut self.stats.backend_errors);
            return self.check(srb, KEY_MEDIUM_ERROR, 0x11, 0);
        }
        for (gpa, from, to) in plan {
            if !memory.write(gpa, &buf[from..to]) {
                return None;
            }
        }
        bump(&mut self.stats.reads);
        self.stats.read_bytes = self.stats.read_bytes.saturating_add(bytes);
        srb.success(bytes)
    }

    /// VERIFY: the range is checked against the capacity and nothing is read from the backend.
    fn verify(&mut self, srb: &Srb<'_>, lba: u64, blocks: u64) -> Option<Reply> {
        match lba.checked_add(blocks) {
            Some(end) if end <= self.sectors => srb.success(0),
            _ => self.check(srb, KEY_ILLEGAL_REQUEST, 0x21, 0),
        }
    }

    fn inquiry(
        &mut self,
        srb: &Srb<'_>,
        memory: &mut dyn GuestWrite,
        cap: u32,
        cdb: &[u8],
    ) -> Option<Reply> {
        if cdb.len() < 6 || cdb[1] & 0x02 != 0 {
            return self.invalid_field(srb);
        }
        let alloc = u64::from(u16::from_be_bytes([cdb[3], cdb[4]]));
        let page: Vec<u8> = match (cdb[1] & 1 != 0, cdb[2]) {
            (false, 0) => standard_inquiry().to_vec(),
            (true, 0x00) => vpd_supported_pages().to_vec(),
            (true, 0x80) => self.vpd_serial(),
            (true, 0x83) => self.vpd_device_id(),
            (true, 0xb1) => vpd_device_characteristics().to_vec(),
            _ => return self.invalid_field(srb),
        };
        data_in(srb, memory, cap, &page, alloc)
    }

    fn mode_sense(
        &mut self,
        srb: &Srb<'_>,
        memory: &mut dyn GuestWrite,
        cap: u32,
        cdb: &[u8],
    ) -> Option<Reply> {
        let ten = cdb[0] == 0x5a;
        if cdb.len() < if ten { 10 } else { 6 }
            || cdb[2] & 0x3f != 0x3f
            || !matches!(cdb[3], 0 | 0xff)
        {
            return self.invalid_field(srb);
        }
        if ten {
            let alloc = u64::from(u16::from_be_bytes([cdb[7], cdb[8]]));
            // Mode data length 6, device-specific at byte 3.
            let header = [0, 6, 0, 0x80, 0, 0, 0, 0];
            data_in(srb, memory, cap, &header, alloc)
        } else {
            // Mode data length 3, device-specific at byte 2.
            let header = [3, 0, 0x80, 0];
            data_in(srb, memory, cap, &header, u64::from(cdb[4]))
        }
    }
}

/// Completes a command whose answer is `data` cut to `alloc`: the bytes go to the guest's pages first.
fn data_in(
    srb: &Srb<'_>,
    memory: &mut dyn GuestWrite,
    cap: u32,
    data: &[u8],
    alloc: u64,
) -> Option<Reply> {
    let want = u64::try_from(data.len()).ok()?.min(alloc);
    if want == 0 {
        return srb.success(0);
    }
    let n = want.min(u64::from(srb.data_transfer_length()));
    if n == 0 {
        // The guest gave no buffer for a command that returns data: not answered, as `answer_srb_for` does.
        return None;
    }
    let (offset, range_len) = srb.range(cap)?;
    let n = n.min(range_len);
    if n == 0 {
        return None;
    }
    let plan = plan_for(srb, offset, n)?;
    let data = &data[..usize::try_from(n).ok()?];
    for (gpa, from, to) in plan {
        if !memory.write(gpa, &data[from..to]) {
            return None;
        }
    }
    srb.success(n)
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

fn plan_for(srb: &Srb<'_>, offset: u64, n: u64) -> Option<Vec<(u64, usize, usize)>> {
    dma_plan(offset, n, |i| {
        le64(srb.packet, 32usize.checked_add(i.checked_mul(8)?)?)
    })
}

fn be64(b: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(b.try_into().ok()?))
}

fn be32(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.try_into().ok()?))
}

/// Answers one `EXECUTE_SRB` packet for `disk` (`max_transfer` is the `max_transfer_bytes` the guest was told). `None`
/// when the packet cannot be trusted or `memory` refuses a write, as [`super::answer_srb_for`]; see the module notes.
#[cfg(test)]
pub(super) fn answer(
    disk: &mut ReadOnlyDisk,
    packet: &[u8],
    memory: &mut dyn GuestWrite,
    max_transfer: u32,
) -> Option<Reply> {
    answer_for(
        disk,
        packet,
        memory,
        max_transfer,
        StorProfile::WindowsShaped,
    )
}

/// [`answer`], with the absent-target answers of `profile` for every other address.
pub(super) fn answer_for(
    disk: &mut ReadOnlyDisk,
    packet: &[u8],
    memory: &mut dyn GuestWrite,
    max_transfer: u32,
    profile: StorProfile,
) -> Option<Reply> {
    let srb = Srb::parse(packet)?;
    if !srb.at_disk() {
        bump(&mut disk.stats.other_address);
        return answer_srb_for(packet, memory, profile);
    }
    bump(&mut disk.stats.commands);
    let cdb = srb.cdb();
    let Some(&opcode) = cdb.first() else {
        return disk.check(&srb, KEY_ILLEGAL_REQUEST, 0x20, 0);
    };
    match opcode {
        // WRITE(6), WRITE(10), WRITE(16), WRITE(12): refused before the CDB is even parsed.
        0x0a | 0x2a | 0x8a | 0xaa => {
            bump(&mut disk.stats.writes_refused);
            disk.check(&srb, KEY_DATA_PROTECT, 0x27, 0)
        }
        0xa0 => {
            if cdb.len() < 12 || !matches!(cdb[2], 0 | 2) {
                return disk.invalid_field(&srb);
            }
            let alloc = u64::from(be32(&cdb[6..10])?);
            if alloc < 16 {
                return disk.invalid_field(&srb);
            }
            data_in(&srb, memory, max_transfer, &report_luns_reply(), alloc)
        }
        0x12 => disk.inquiry(&srb, memory, max_transfer, cdb),
        0x25 => {
            if cdb.len() < 10 || cdb[2..6] != [0; 4] || cdb[8] & 1 != 0 {
                return disk.invalid_field(&srb);
            }
            let data = read_capacity_10(disk.sectors);
            data_in(&srb, memory, max_transfer, &data, u64::MAX)
        }
        0x9e => {
            if cdb.len() < 16 || cdb[1] & 0x1f != 0x10 {
                return disk.invalid_field(&srb);
            }
            let alloc = u64::from(be32(&cdb[10..14])?);
            let data = read_capacity_16(disk.sectors);
            data_in(&srb, memory, max_transfer, &data, alloc)
        }
        0x1a | 0x5a => disk.mode_sense(&srb, memory, max_transfer, cdb),
        // No data and no state: TEST UNIT READY, SYNCHRONIZE CACHE(10/16), START STOP UNIT, PREVENT ALLOW MEDIUM
        // REMOVAL. None of them touches the backend (a flush on a read-only disk would be a write-side call).
        0x00 | 0x1b | 0x1e => {
            if cdb.len() < 6 {
                return disk.invalid_field(&srb);
            }
            srb.success(0)
        }
        0x35 | 0x91 => {
            if cdb.len() < if opcode == 0x35 { 10 } else { 16 } {
                return disk.invalid_field(&srb);
            }
            srb.success(0)
        }
        0x2f => {
            if cdb.len() < 10 || cdb[1] & 0x06 != 0 {
                return disk.invalid_field(&srb);
            }
            let lba = u64::from(be32(&cdb[2..6])?);
            let blocks = u64::from(u16::from_be_bytes([cdb[7], cdb[8]]));
            disk.verify(&srb, lba, blocks)
        }
        0x8f => {
            if cdb.len() < 16 || cdb[1] & 0x06 != 0 {
                return disk.invalid_field(&srb);
            }
            let lba = be64(&cdb[2..10])?;
            let blocks = u64::from(be32(&cdb[10..14])?);
            disk.verify(&srb, lba, blocks)
        }
        0x28 => {
            if cdb.len() < 10 || cdb[1] >> 5 != 0 {
                return disk.invalid_field(&srb);
            }
            let lba = u64::from(be32(&cdb[2..6])?);
            let blocks = u64::from(u16::from_be_bytes([cdb[7], cdb[8]]));
            disk.read(&srb, memory, max_transfer, lba, blocks)
        }
        0x88 => {
            if cdb.len() < 16 || cdb[1] >> 5 != 0 {
                return disk.invalid_field(&srb);
            }
            let lba = be64(&cdb[2..10])?;
            let blocks = u64::from(be32(&cdb[10..14])?);
            disk.read(&srb, memory, max_transfer, lba, blocks)
        }
        // Everything else, MODE SELECT(6) `15` and (10) `55` and READ(6) `08` included, is an unsupported opcode.
        _ => disk.check(&srb, KEY_ILLEGAL_REQUEST, 0x20, 0),
    }
}

#[cfg(test)]
mod tests;
