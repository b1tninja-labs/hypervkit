# Disk identity, partition attach, I/O limits and the sense retry matrix (storport, classpnp, disk, partmgr)

Status: 2026-12-19. Read-only analysis with the Ghidra MCP (project `hyperv`, programs under `/guest`). It closes part of
the open list of `docs/ghidra-scsi-boot-findings.md` section 7 and ends in a concrete "read-only SCSI disk" behaviour spec
(section 8). Nothing was run, renamed, retyped, commented, imported, re-analysed or saved; no symbol or PDB download.

Tags: **observed** = read from the decompilation of the named function (constants, compares, stores); **inferred** =
follows from observed facts; **memory** = a name or value I recall from Windows headers (IOCTL names, SRB flag names, bus
type names) and did not verify - every such name is marked, the numeric constants beside it are observed. Confidence is
high / medium / low. All addresses are `0x14....` in the image of the program named in the heading; image base `0x140000000`.

## 0. Binaries, method, limits

| Program | Version (from its version resource) | Functions |
|---|---|---|
| `/guest/partmgr.sys` | FileVersion `10.0.26100.10248` (read at `0x14002e2f0`) | 438 |
| `/guest/Classpnp.sys`, `/guest/disk.sys`, `/guest/storport.sys` | not read here (same set as the boot-findings note) | 654 / 284 / 2948 |

- `analysis_status` for `partmgr.sys` and `Classpnp.sys` still answered `analyzing: true, analyzed: false` at the start of
  this session. As the playbook says, **no xref or call-graph result was used**; everything is decompiler text, read through
  scripts that decompile every function and filter the text (callers were found by grepping for the callee name). A claim
  "nobody else calls X" therefore means "no decompiled text contained X(" and is only as good as the decompiler.
- Function names are Ghidra `FUN_<addr>` names, except exported `Class*` names. Fields are named by offset (`fdoext+0x280`):
  no struct was created.
- Scripts written by the MCP server to `C:\Users\<user>\ghidra_scripts` (class names `Pb...`): `PbPmIoctl1`, `PbPmImp1`,
  `PbPmGrep2/4/5`, `PbPmUtf3`, `PbSpAll6`, `PbSpGrep7/8`, `PbSpCall1`, `PbCtx1..7`, `PbExp1`, `PbRng1..3`, `PbRw1`, `PbMt1`,
  `PbMs1/2`, `PbDk1`, `PbVp1/2`, `PbCf1` (all call getters and the decompiler only). The stale compile errors at the top of
  every script output belong to other agents' failed scripts. No refusal from Ghidra or any safeguard occurred.
- The decompiler text of `ClassInterpretSenseInfo` (`0x140011000`) is 2604 lines; section 6 was read from its sense-key
  tree, not line by line. The retry matrix is therefore a **partial** table, with the unread parts named.

## 1. VPD 0x83 and the identity of a LUN (storport) - partly closed

### 1.1 What storport does with the page (observed)

- The page is fetched once and stored whole in the LUN record (`+0x40`, boot-findings section 1 step 4). It is **not** parsed
  at probe time.
- `FUN_14003c830` (`0x14003c830`, args: old page, new page): the page-0x83 comparison. For each designator it reads byte 1
  of the designator header; it **skips every designator whose association field (`byte1 & 0x30`) is not 0** (only
  "associated with the logical unit" counts) and every one whose **designator type (`byte1 & 0x0F`) is above 8**. Two
  designators match when code set (`byte0 & 0x0F`) and type are equal; it records, per type, "present in both" and, when the
  lengths and bytes are equal, "equal". Walk: header 4 bytes (`00 83 <len16 BE>`), page length capped at `0xFFFF`, each
  designator = 4-byte header (`byte3` = length) plus data. Confidence: high for the filter, medium for the use of the
  result.
- `FUN_14003d678` (`0x14003d678`): returns true for a page whose designators are non-empty and whose **every data byte is
  `0x00` or `0x20`** (`(b & 0xDF) == 0`): an all-blank designator page is treated as "no identity".
- `FUN_14003d53c` (`0x14003d53c`) combines the two to compare two LUN records: both without a page -> compare the serial
  string (VPD 0x80 text); a blank page on either side -> "not comparable" results; otherwise `FUN_14003c830`. Its caller
  was not located. `FUN_1400c4e04` (`0x1400c4e04`) walks a global list (resource at `0x140176480`) of known LUN records and
  reuses four stored dwords (a 16-byte value, GUID-shaped) of the first record whose page compares equal, when a registry
  lookup returned "not found". Inferred: storport recognises "the same device again" (for example another path or a
  re-enumeration) by the **association-0 designators of VPD 0x83**, falling back to the serial number. Confidence: medium.

### 1.2 What was not found

- The function that turns the stored page into the **device-id property** (`IOCTL_STORAGE_QUERY_PROPERTY`, id 2; the
  numeric id is observed in partmgr, its name is memory) and picks "the" designator: not located. The candidates
  `FUN_14003e510` (an SRB-status-to-NTSTATUS table), `FUN_1401028cc`, the many `0x82/0x83` compares in storport are the opcode
  tables of unrelated code. **Open: designator preference order (type, code set).**
- The instance-id suffix: the format strings of the boot-findings note are `SCSI\...` strings built from INQUIRY text; how
  a serial or designator enters the *instance* part was not traced. **Open.**
- The registry value names `DeviceIdentifierPage` and `SerialNumber` are written by `FUN_14014147c` (`0x14014147c`) with
  value type 3 (binary) and a REG_SZ-like call; it is the "DEVICEMAP\Scsi" style registration, not a lookup path. Confidence:
  medium.

### 1.3 What a guest does with a missing or blank VPD 0x83 (inferred)

A disk without page 0x83 (not listed in VPD 0x00) or with a blank one is still enumerated (boot-findings section 4); identity
falls back to INQUIRY vendor/product/revision plus the VPD 0x80 serial. Windows does **not** invent a designator in the code
read here. Advice: provide VPD 0x80 and a VPD 0x83 with one association-0 designator that is constant and non-blank (see
section 8). The rest of "unique" is partmgr's own DiskId, section 2.4.

## 2. partmgr.sys: what it reads and keeps

### 2.1 Geometry and capacity at start (`FUN_140009ab4` = IRP_MN_START_DEVICE handler; `FUN_1400064a0` = size refresh) - observed, high

Start sequence of the partmgr filter for a disk (`0x140009ab4`):

1. forwards the start IRP down synchronously (to disk.sys) and goes on only on success;
2. copies bits `0x40001` of the lower `DEVICE_OBJECT.Characteristics` (bit 0 = removable, `FILE_REMOVABLE_MEDIA`, memory)
   into its own object; a removable lower device also sets a flag in its extension;
3. device number: `0x2D1084` (`IOCTL_STORAGE_GET_DEVICE_NUMBER_EX`, memory), falling back to `0x2D1080`
   (`IOCTL_STORAGE_GET_DEVICE_NUMBER`, memory); failure of both fails the start;
4. the persistent **DiskId** (section 2.4);
5. storage properties through `IOCTL_STORAGE_QUERY_PROPERTY` (`0x2D1400`, memory name) with `PropertyStandardQuery`: **property
   0 (device descriptor, `0x28` bytes first) is mandatory** - its failure fails the start - and then, each ignoring failure:
   2 (device id), 4 (write cache, only if the lower device is not removable), 6, 7, 8, 0xB, 0xE, 0x3C, 1 (adapter), 0x39, 5.
   Property-id names are memory (0 device, 1 adapter, 2 device id, 4 write cache, 5 miniport, 6 access alignment, 7 seek penalty,
   8 trim);
6. a first partition-table build (`FUN_140004eec`, section 2.3), a device interface registration and the ARC name.

So **partmgr itself does not need VPD 0x83**; it asks the class driver for the device descriptor (which classpnp builds from
the INQUIRY data and the adapter descriptor) and treats everything else as optional.

`FUN_1400064a0` (size refresh, `0x1400064a0`): sends `0x7405C` (`IOCTL_DISK_GET_LENGTH_INFO`, memory; 8 bytes -> `ext+0xD0`);
if that fails or returns 0 it sends `0x700A0` (`IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`, memory; `0x28` bytes, DiskSize taken from
offset `0x18`); then `0x70000` (`IOCTL_DISK_GET_DRIVE_GEOMETRY`, memory; `0x18` bytes into `ext+0xD8`: cylinders, MediaType at
`ext+0xE0`, tracks, sectors per track, **BytesPerSector at `ext+0xEC`**). It requires BytesPerSector != 0 and (a helper says
"power-of-two" or the value is >= 0x200); the sector-size shift is the position of the highest set bit (`ext+0xF0`), total
sectors = length >> shift (`ext+0xF8`). MediaType `0xB` (memory: `RemovableMedia`) changes the layout logic (section 2.2).
A media length of 0 on both paths leaves the disk with 0 sectors (no partitions). Confidence: high for the sequence, medium
for the helper.

### 2.2 MBR, protective MBR and GPT detection (`FUN_140005988`, `FUN_140006ce8`, `FUN_140011728`) - observed, high

`FUN_140005988` (`0x140005988`) reads **LBA 0, one sector** (`1 << shift` bytes) through `FUN_1400126f0` (internal IOCTL/read
helper) into a buffer and classifies:

| Condition | Style value stored at `ext+0x100` |
|---|---|
| bytes `0x1FE..0x1FF` are `55 AA`, partition entry 0 type (`+0x1C2`) is `0xEE` and the type bytes of entries 1..3 (`+0x1D2`, `+0x1E2`, `+0x1F2`) are 0 | **1** (protective MBR, so GPT) |
| `55 AA` present, otherwise: `FUN_140006ce8` says valid | **2** |
| `55 AA` present, `FUN_140006ce8` says invalid | **0** |
| no `55 AA` | **2** |

The meaning of the values 0, 1, 2 was not named in the code read (inferred: 1 = GPT, 2 = MBR-or-empty, 0 = unrecognisable).
`FUN_140006ce8` (`0x140006ce8`) accepts a sector when it has `55 AA` and byte 0 is `0xE9` or `0xEB` (a jump: the check is
`(byte0 + 0x17) & 0xFD == 0`), or, for media type `0xB`, when it carries the NTFS OEM string `"NTFS    "` at offset 3 and
no entry has a non-zero type; otherwise each of the four entries (`+0x1BE`, stride `0x10`) must pass `FUN_140005a58`
(start + length inside the disk; type `5`/`0xF` handled as extended). Confidence: high for constants; medium for the intent.

GPT: `FUN_140011728` (`0x140011728`) reads **one sector at LBA 1** (primary) or **at last LBA = total sectors - 1** (backup;
the loop tries the primary first and the backup second, only the primary when the disk object flag `ext+0xC8 & 1` is set) and
accepts the header only if all hold: signature `"EFI PART"` (`0x5452415020494645`), revision `0x00010000`, header size
`0x5C`, partition-entry size (offset `0x54`) `0x80`, entry count (offset `0x50`) in `1..0x400`, `MyLBA` (offset `0x18`) equals
the LBA that was read, header CRC32 (offset `0x10`, zeroed during the computation) correct, and `FirstUsableLBA` (offset
`0x28`) not below `ceil(entries*0x80 / sector) + 2`. Failure is `0xC0000032` (memory: `STATUS_DISK_CORRUPT_ERROR`). The writer
(`FUN_140011ad8`, `0x140011ad8`; used when a layout is changed) shows the same layout and a **protective MBR** written with
type `0xEE`, start `1`, size `0xFFFFFFFF`, signature `55 AA`, and the **MBR signature dword at `+0x1B8` carried over**.
Entry-array CRC and entry parsing were not read (open). Confidence: high.

### 2.3 Partition table build (`FUN_1400061a8`, `FUN_140005f68`) - observed, medium

`FUN_1400061a8` (`0x1400061a8`) walks the four MBR entries, follows extended partitions (types `5`, `0xF`) by reading further
sectors (`FUN_140005b68`) until an entry fails `FUN_140005a58`, and builds `0x90`-byte records: start and length in
**bytes** (`LBA << shift`), type, "boot indicator = (byte0 == 0x80)", a "recognised type" flag from the mask `0x8021` (types
0, 5, 0xF), hidden sectors and the 4-byte MBR signature (`+0x1B8` of sector 0) at record offset `+8`. `FUN_140005f68`
(`0x140005f68`) builds the single whole-disk partition for the superfloppy case (media type `0xB` or `55 AA` present). The
MBR **signature is read and kept, never generated, during attach** in the code read; a zero signature is written by the
"initialise empty MBR" helper `FUN_14001126c` (`0x14001126c`: `+0x1B8 = 0`, `55 AA`) and set only by the layout-change path
`FUN_14001131c` (`0x14001131c`).

### 2.4 The "disk GUID": DiskId, GPT GUID and the signature are three different things (observed, high)

- **DiskId** (`FUN_140029720`, `0x140029720`): a **registry value `DiskId` (REG_SZ GUID string) in the device's own registry
  key**, opened by `FUN_140029a28` and addressed with a handle-relative `RtlQueryRegistryValuesEx`. If the value does not exist
  (`0xC0000034`), partmgr creates a **random GUID** with `ExUuidCreate`, writes it with `RtlWriteRegistryValue` and uses it.
  It is **not derived from VPD 0x83, the MBR signature or the GPT GUID**. It identifies the disk to the volume manager as
  "`{DiskId}#<partition offset in hex, 16 digits>`" (format string at `0x140015c30`, built by `FUN_140022e94`,
  `0x140022e94`) and survives while the PnP device key survives (instance id stable) - so a **stable device instance id is
  what keeps the same DiskId**; if the identity (section 1) changes, Windows sees a new device with a new DiskId.
- **GPT disk GUID**: bytes `0x38..0x47` of the GPT header (the writer copies four dwords there from the layout). Kept as is.
- **MBR disk signature**: dword at `0x1B8`. Kept as is.
- `ConflictPolicy`, `SanPolicy`, `Attributes`, `SnapshotDataCache`, `PartitionTableCache` are partmgr registry names
  (strings at `0x140015908`, `0x140015938`, `0x1400154b8`, `0x140015440`, `0x140015c06`). `Attributes` is a **REG_DWORD
  stored per device** (read `FUN_1400298bc`, `0x1400298bc`; written `FUN_140022908`, `0x140022908`): the persisted
  read-only / offline attribute is partmgr's own state, **not read from the disk**. How `ConflictPolicy` (duplicate
  signature or GUID between two disks) and `SanPolicy` (bus type vs offline) are applied was not read: **open**. Practical
  risk: two disks that present the same MBR signature or GPT GUID (a clone of one image) may be taken offline by the
  collision policy; give each presented disk image a unique signature/GUID.

### 2.5 Offline and read-only (observed + inferred)

partmgr **does not probe writability at attach**. `IOCTL_DISK_IS_WRITABLE` (`0x70024`, memory name) is only compared in its
dispatch routines (`FUN_1400040d0`, `FUN_1400088c0`, `FUN_140008e00`) and forwarded; disk.sys answers from the MODE SENSE
write-protect bit (`0x140014e30`, boot-findings section 3.2). Read-only/offline as a user-visible attribute is the registry
`Attributes` dword above. Whether the disk becomes offline because of a SAN policy depends on the bus type in the device
descriptor (property 0 parsed by `FUN_14000fb80`, not read): **open**.

## 3. READ / WRITE CDB and the transfer-length chain (classpnp) - partly closed

### 3.1 10-byte vs 16-byte (observed, high for the switch, medium for "reads too")

- Flag: **`fdoext+0x280` bit `0x20`**. It is set in `ClassReadDriveCapacity` (`0x14001f260`) when READ CAPACITY(10) returned
  `last_lba == 0xFFFFFFFF` (boot-findings 3.1), and also unconditionally when `(*(fdoext+0x478)+0x350) & 1` is set (a
  per-device flag, source not traced).
- `FUN_14002e818` (`0x14002e818`; a synchronous write helper with `(fdoext, srb, lba, block_count, ...)`) builds either
  **WRITE(10)**: byte 0 `0x2A`, LBA big-endian in bytes 2..5, 16-bit block count in bytes 7..8, CDB length 10, or, when the flag
  is set, **WRITE(16)**: byte 0 `0x8A`, 64-bit LBA in bytes 2..9, 32-bit block count in bytes 10..13, CDB length `0x10`. Time-out
  value `0x10` seconds is stored beside it (medium). `disk.sys` `FUN_1400106d0` selects VERIFY `0x2F` or `0x8F` with the same
  flag. The main transfer path (`ClassBuildRequest` `0x140036820`, the transfer packet builder in the `0x14002xxxx` range)
  was not located; READ(10)/(16) = `0x28`/`0x88` is **inferred** from the pair above. **Open: the main read/write builder.**

### 3.2 Maximum transfer length (observed, medium to high)

1. Initial value, `FUN_14005fc68` (`0x14005fc68`, device init): `max = min(AdapterDescriptor.MaximumTransferLength,
   (AdapterDescriptor.MaximumPhysicalPages - 1) << 12)`, where the "pages" dword is read at descriptor offset `+0xC`, then
   **floored at `0x1000`**. A descriptor with `MaximumPhysicalPages == 0` gives 0 and therefore `0x1000`. Stored at
   `fdoext->(+0x478)->+0x28C`. (Descriptor field names are memory; the offsets are observed.)
2. `ClassReadDriveCapacity`: if the 16-byte flag is clear, `max = min(max, 0xFFFF << sector_shift)` (the 10-byte CDB's
   16-bit count; `sector_shift` is the byte at `fdoext+0x282`).
3. `ClassSplitRequest` (`0x140036c30`): when a request of length `L` is split because it exceeded the limit and `L` is below
   the stored limit, the stored limit is **lowered to `L`** (never below `0x1000`) and the request is re-issued. So a miniport
   that fails a large transfer with a status that makes classpnp split permanently shrinks the limit down to 4 KiB.
4. The chain end is storport (maximum transfer length of the adapter, from the storvsc miniport's port configuration); for the
   synthetic disk that is in `docs/ghidra-storvsc-findings.md`.

Consequence for a responder: report a sensible `MaximumTransferLength`/physical pages via the miniport, and implement
READ(10)/(16) and WRITE(10)/(16) with the full CDB layouts; never rely on a per-command rejection to teach the guest a limit.

## 4. TEST UNIT READY, START STOP UNIT, UNIT ATTENTION - partly closed

- **TEST UNIT READY (`00 00 00 00 00 00`)**: still **not found** in storport's probe, in classpnp's init (`FUN_14005be94`,
  `0x14005be94`), or in disk.sys's start path. It belongs to media-change polling (`ClassInitializeTestUnitPolling`
  `0x14001d440`, `ClassCheckMediaState` `0x140004ea0`) - not read; likely only for removable media (memory). A fixed disk
  that answers TUR with GOOD is safe; one that rejects it was not shown to be an error. Open, low.
- **START STOP UNIT**: `ClassSendStartUnit` (`0x140020170`) builds `1B <byte1> 00 00 <byte4> 00`: byte 0 `0x1B`, byte 4 with
  bit 0 set (START), byte 1 bit 0 (IMMED) cleared and the LUN bits `(srb LUN << 5)` OR-ed in, CDB length 6, **time-out
  `0xF0` = 240 s**, asynchronous. It is sent **only as the reaction to a NOT READY sense with ASC `04h` ASCQ `02h`**
  ("initializing command required") and only when the fdo flag `0x280 & 4` is set and the SRB flag at bit 28 is clear. A disk
  that never reports that sense never gets one. High.
- **UNIT ATTENTION on first access**: the guest does not expect one. If it arrives it is a **retried** condition for the
  codes read (section 6): 28h/29h feed the media-change state machine (`FUN_140016970`), 2Ah/09h (capacity data changed) and
  3Fh/01h retry with interval 1 and re-read capacity (`FUN_140029ec0`), 3Fh/02h and 3Fh/03h invalidate device relations and
  set interval 5 (a rescan), 38h/07h (thin-provisioning soft threshold) is **not** retried. The default retry bit for other
  UA codes was not confirmed. Rule for a responder: do not raise UNIT ATTENTION unless a state really changed; one UA per
  event, cleared by the next command (as SPC requires). Medium.

## 5. MODE SENSE 6 vs 10 and the caching page - closed

- **Default is MODE SENSE(6)** for every bus type except one. The builder `FUN_140061db0` (`0x140061db0`) reads a byte at
  `*(fdoext+0x480)+0x26` and uses MODE SENSE(10) only when it is non-zero. That byte is written once, in `FUN_14005be94`
  (`0x14005be94`), as `(descriptor.BusType == 0x13)` where the value is read at device-descriptor offset `+0x1C` (the
  `STORAGE_DEVICE_DESCRIPTOR.BusType` offset, memory; `0x13` is `BusTypeUfs` in the memory of the bus type enum). Any SCSI or
  virtual bus type therefore gets **MODE SENSE(6)** (`1A`, 6-byte CDB). Implement (10) anyway; it costs little
  (`ClassModeSenseTranslate`, `0x14001bde0`, reads the same byte to decide whether to convert a 10-byte header to the 6-byte
  layout). High for the rule, medium for the bus type name.
- The default maximum retry count (section 6) is also set in the same function: `fdoext->(+0x478)->+0x294 = 8` (after first
  taking a global value). High.
- **Caching page (08h)** is **not read at attach**. `disk.sys` `FUN_140010b94` (`0x140010b94`, the "set cache" worker) and
  `FUN_140016410` (`0x140016410`, the "get cache" worker) issue `ClassModeSense(fdo, buf, 0xC0, page 8)`; a reply shorter than 4
  bytes is retried once, a missing page 08h is the error `0xC00000BB` (observed `-0x3fffff45`, memory: not supported), and a
  too-short page (`page_length + 2 < 0xC` when a size check applies) is an invalid-parameter style failure
  (observed `-0x3fffffff`, i.e. `0xC0000001`). When the user
  changes write cache the driver edits bits of byte 2 (WCE bit 2, RCD bit 0, an "abort pre-fetch" bit 1) and the retention
  priorities (byte 3), sends **MODE SELECT** with the PS bit cleared, and tries twice. A read-only disk may answer MODE SENSE
  page 08h with a minimal page (`08 12 ...`, WCE 0) or fail it; both are survivable. WP detection uses page `3F`
  (boot-findings 3.2). High.

## 6. Sense interpretation and retry (classpnp `ClassInterpretSenseInfo`, `0x140011000`) - partial

Parameters (positional, from use): `(fdo, srb, major_function_byte, ?, retries_so_far, *status_out, *retry_interval_out)`.
Sense is taken from the SRB's auto-sense buffer; response code `0x70..0x73`, key = byte 2 & 0x0F, ASC byte 12, ASCQ byte 13
(boot-findings 3.3). `retry` below means the function reports "retry the request" to its caller; **whether it really
retries is bounded by the limit of section 6.3**.

### 6.1 SRB status first (srb byte 3, `& 0x3F`) - observed, medium

| SrbStatus | NTSTATUS | Retry |
|---|---|---|
| `0x01` success | (continue with SCSI status) | n/a |
| `0x04` error | `0xC0000185` (I/O device error) | yes |
| `0x14` | `0xC0000185` | only while `retries_so_far <= 1` |
| `0x16` | `0x80000016`/`0xC0000185` depending on fdo flag `0x30 & 2` | yes when that flag is clear |
| `0x20`, `0x21` | `0xC000000E` (no such device) | **no** |
| `0x38` | `0xC000050A` | no |
| above `0x38` or any unlisted value | `0xC004000B` (a retry-class code) | yes |
| `0x12` data overrun | success for INQUIRY/MODE SENSE when length is self-consistent (boot-findings), else `0xC000003C` | no |

SRB flags bit 12 (`0x1000`, name unknown): when set the request is **never retried** (read in the retry-limit helper and at
the tail of the function).

### 6.2 Sense key tree (CHECK CONDITION) - observed, partial

| Key | Behaviour | Status | Retry / interval |
|---|---|---|---|
| 0 NO SENSE | with the first condition: error | `0xC0000185`, else `0xC0000173` | first yes, second no |
| 1 RECOVERED | success, with log/notify for ASC 14h/15h (event `0xC0040006`), 17h/18h (`0x80040021`), **5Dh predictive failure** (notifies failure prediction, once per device) | 0 | no |
| 2 NOT READY | default `0xC00000A3` (device not ready). **ASC 04h**: ASCQ 00h -> retry, interval **10**; 01h (becoming ready) -> retry with a notification; 02h (init command required) -> send START UNIT (section 4); 03h (manual intervention) -> `0xC0000013` no retry; 04h (format in progress) -> retry; 07h -> no retry; 08h -> **no retry**, interval 1; 14h -> `0xC000022D` retry. **ASC 3Ah** (medium not present) -> `0xC0000013`, **no retry**, media-change state updated (ASCQ `CCh` -> state 3, else 2). SrbStatus `0x18` mapped to `0xC0000476`. | | |
| 3 MEDIUM ERROR | `0xC000009C` (data error), **no retry**; ASC 30h/01h -> `0xC0000014`; ASC 30h/03h -> `0x80000027` | | no |
| 4 HARDWARE ERROR | `0xC0000185`, **retry**; ASC 3Eh/02h (LUN timed out) -> no retry; a policy flag at `+0xF10` of a struct can force `0xC0000483` no retry | | yes (bounded) |
| 5 ILLEGAL REQUEST | ASC 24h (invalid field in CDB) -> `0xC0000010`, **no retry**; opcodes `16h/17h` (RESERVE/RELEASE 6) that fail with it are **rewritten to `56h/57h`** (10-byte) and retried once, the fdo flag `+0x4F0 \|= 8` records it; ASC 20h not separately seen (falls to the same family, inferred); some ASC 74h-class codes map to `0xC0000307`..`0xC000030B` | | no |
| 6 UNIT ATTENTION | 28h -> media-change state; 29h -> media-change state; 2Ah/09h capacity changed -> re-read capacity, retry, interval 1; 38h/07h -> no retry; 3Fh/01h -> retry, interval 1 and scan; 3Fh/02h, 3Fh/03h -> `IoInvalidateDeviceRelations`, interval 5; 5Ah/01h, 5Ah/02h and 5Dh -> notifications | | mostly yes |
| 7 DATA PROTECT | write opcode (`0Ah`, `2Ah`, `8Ah`, `AAh`) -> `0xC00000A2` (media write protected); other opcodes -> `0xC0000022` (access denied); ASC 27h/07h -> `0xC0000461` | | **no** |
| 8 BLANK CHECK | `0x80000022` | | no |
| 0Bh ABORTED COMMAND | `0xC0000185`, **retry** unless the command is on the "offload" list; ASC 55h/03h (insufficient resources) -> `0xC000009A` no retry; ASC 0Dh/04h -> status 0 | | yes (bounded) |
| 0Ah, 0Dh | ASC 0Dh/04h on key 0Ah or 0Bh gives success | 0 | no |

Retry interval is the value stored in `*retry_interval_out`: `10` for NOT READY/ASC 04h, `1` or `5` for the UA cases, else 0
(units were not confirmed; classpnp's interval is in seconds in memory). Medium-low for the individual cells, high for the
shape: **keys 3, 7, 8 and ILLEGAL REQUEST/24h are final; NOT READY/04h, ABORTED COMMAND, HARDWARE ERROR and most UNIT
ATTENTION are retried; MEDIUM ERROR is never retried.**

### 6.3 How many retries (observed, high for the helper)

The retry-limit helper `FUN_140010a50` (`0x140010a50`; the same code is inlined at `0x14000bd90`) computes the **remaining**
retries as `limit - retries_so_far` (`srb_context+0x39` counts the tries) with `limit` by CDB opcode:

| Opcode | Limit |
|---|---|
| `1E` PREVENT ALLOW, `1A`/`5A` MODE SENSE, `25` READ CAPACITY(10), `9E` SERVICE ACTION IN(16), `83` with action `10h` | **1** |
| `83` with action `11h`, `84` with action `07h` | **2** |
| READ/WRITE family `08 0A 28 2A 88 8A A8 AA` | `fdoext->(+0x478)->+0x294` = **8** by default (set in `FUN_14005be94`); **0** when SRB flag bit 12 is set |
| everything else (INQUIRY, TUR, START STOP, SYNCHRONIZE CACHE, ...) | **0** through this path (synchronous sends such as `ClassSendSrbSynchronous` take their own retry argument at the call site, not read) |

So an unexpected failure of a data transfer is tried up to nine times in all (the first try plus eight retries) before the
class driver gives up; one failure of a MODE SENSE or READ CAPACITY is tried twice.

### 6.4 Not read

- the paths for ASC `20h`, `21h`, `25h` (invalid opcode/LBA), `2Ch`, `3Dh`, `3Eh`; the remaining lines `1960..2040` and the
  tail logging block;
- the delay unit and the real default of the UA branches that reach the common tail without setting the retry bit.

## 7. VPD 0xB0, 0xB1, 0xB2 (classpnp) - closed for B0/B1, not for B2

- storport's probe does not request them (boot-findings 1). **classpnp does**, on demand (the storage property queries that
  partmgr issues at start - seek penalty and trim, ids 7 and 8): `0x140001680` sends INQUIRY EVPD page **`B0`** with
  allocation `0xFF`, gated on a bit of `*(fdoext+0x480)+0x10` (bit 0; origin not traced). A page shorter than 16 bytes, or a
  byte-1 other than `B0`, yields no data and no failure of the device; when `>= 0x24` bytes arrive it reads the unmap/optimal
  fields at offsets `0x14`, `0x18`, `0x1E`, `0x20` (and `0x0D`). `0x140008e10` sends page **`B1`** (device characteristics,
  allocation `0x40`) and requires **page length byte (offset 3) `0x3C` and page code `B1`**, else the reply is ignored.
  Answering ILLEGAL REQUEST/24h to either is harmless: partmgr ignores the property failure.
- VPD `B2` (thin provisioning) was not seen as a request in classpnp or disk.sys (`-0x4E` compares: none).

## 8. Minimal read-only SCSI disk behaviour spec

All numbers are what the code above reads. "Wrong" says what the guest was shown to do; where the code was not read, it says
so. Sense is **fixed format** `70 00 <key> 00 00 00 00 0A 00 00 00 00 <ASC> <ASCQ> 00 ...` (18 bytes; the miniport side limits
are in `docs/ghidra-storvsc-findings.md` section 3).

| Command (CDB pattern) | Minimal valid response | If wrong |
|---|---|---|
| REPORT LUNS `A0 00 00 00 00 00 <len32> 00 00` | first request len `0x10`: `u32 BE list_length` (= 8 per LUN), 4 zero bytes; LUN 0 = 8 zero bytes; a longer second request gets the full list | reply shorter than its own header -> `0xC0000184`; guest then falls to the LUN scan loop (boot-findings 1) |
| INQUIRY standard `12 00 00 00 24 00` (and a second with `min(byte4+5, FF)` when additional length > `0x36`) | 36 bytes: byte 0 `00` (PQ 0, type disk), byte 1 `00` (not removable), byte 2 `05`/`06`, byte 3 `02`, byte 4 `1F` or more, vendor 8 / product 16 / revision 4 ASCII, **constant across boots** | PQ != 0 or byte 0 >= `0x20` -> LUN not created; text change -> new device instance, new DiskId (sections 1, 2.4) |
| INQUIRY VPD 00 `12 01 00 00 FF 00` | `00 00 00 <n>` then page codes ascending, list `00 80 83` (add `B0`/`B1` only if implemented per section 7) | missing page 0x00: not fatal, 0x83/0x80 are then not requested |
| INQUIRY VPD 80 `12 01 80 00 FF 00` | `00 80 00 <n>` + serial (ASCII, constant, not all spaces) | blank/missing: falls back to INQUIRY text |
| INQUIRY VPD 83 `12 01 83 00 FF 00` (re-issued with `page_length + 4` if larger) | `00 83 <len16>` then at least one designator with **association 0 (`byte1 & 0x30 == 0`)**, type `1`..`8`, non-blank data: e.g. `01 01 00 <n>` (code set ASCII, type T10 vendor id) or `01 03 00 08 <8 bytes>` (NAA) or `01 08 ...` (SCSI name string) | designators with association != 0 or type > 8 are ignored for matching; all-blank data counts as "no identity" (section 1.1) |
| READ CAPACITY(10) `25 00 x8` | 8 bytes: `u32 BE last_lba`, `u32 BE block_length` (512 or 4096); last_lba = `FFFFFFFF` only for disks beyond 2^32 - 1 sectors | fewer than 8 bytes: retried once then `0x80000011`; non-power-of-two block length: not accepted in the sector-size shift (partmgr requires != 0 and power-of-two/>= `0x200`) |
| READ CAPACITY(16) `9E 10 00 .. 00 00 00 0C 00 00` | 12 bytes: `u64 BE last_lba`, `u32 BE block_length` (a full 32-byte reply is allowed) | as above; the 16-byte CDB flag stays set for the life of the device |
| MODE SENSE(6) `1A 00 3F 00 C0 00` (page 3F), also page `08`, `1C` | 4-byte header `<len> <medium 00> <device-specific> <bd-len 00>`; **device-specific bit 7 (`0x80`) = write protected**; any pages may follow; `len` = bytes after byte 0 | WP bit decides `STATUS_MEDIA_WRITE_PROTECTED` at attach; reply under 4 bytes -> `0xC0000001`-class failure; page 08/1C missing -> only cache/failure-prediction features degrade (section 5) |
| MODE SENSE(10) `5A 00 3F 00 00 00 00 00 C0 00` | 8-byte header, device-specific at **byte 3** | only used for bus type `0x13`; implement for safety |
| READ(10) `28 ..` / READ(16) `88 ..` | the data; `data_transfer_length` = request length | short or failing: up to 8 retries (section 6.3), then I/O error to the file system |
| WRITE(10)/(16) `2A`/`8A` | **CHECK CONDITION, key 7 DATA PROTECT** (`70 00 07 .. 00 27 00`) | key 7 on a write -> `STATUS_MEDIA_WRITE_PROTECTED`, **never retried**; any other key gets retried or fails as I/O error |
| SYNCHRONIZE CACHE `35 ..` | GOOD, no data | key 5 / ASC 24h or 20h -> not retried, caching policy continues |
| START STOP UNIT `1B ..` | GOOD | only sent after NOT READY/04h/02h |
| TEST UNIT READY `00 x6` | GOOD | not found in attach; media-polling only |
| PREVENT ALLOW MEDIUM REMOVAL `1E ..` | GOOD or ILLEGAL REQUEST/24h | limit 1 retry; 24h final |
| unsupported opcode | CHECK CONDITION, key 5, ASC `20h` or `24h`, ASCQ 0 | final, status `0xC0000010` |
| VERIFY(10)/(16) `2F`/`8F` | GOOD | not used at attach |

Attach order the guest follows (boot-findings 1, partmgr 2.1): REPORT LUNS -> INQUIRY -> VPD 00/83/80 -> disk.sys start:
READ CAPACITY, MODE SENSE `3F` (WP) -> partmgr: length/geometry IOCTLs, LBA 0, then LBA 1 or the last LBA for a GPT.
**Disk content must be coherent**: sector 0 with `55 AA` (protective MBR type `EE` for GPT); a GPT header with correct CRC32,
`MyLBA` = 1, header size `0x5C`, entry size `0x80`, a backup header at the last LBA.

## 9. Closed, open, contradictions

Closed: GPT/MBR checks and the exact fields (2.2); where the disk GUID comes from (2.4); which IOCTLs partmgr issues (2.1);
10 vs 16 byte switch and its flag (3.1); transfer-length chain (3.2); START STOP behaviour (4); MODE SENSE default (5);
caching page use (5); retry-limit table by opcode (6.3); SRB-status table (6.1); VPD B0/B1 handling (7).

Open: designator preference and the instance-id suffix (1.2); the type and association rules beyond "association 0, type <= 8"
for the `STORAGE_DEVICE_ID_DESCRIPTOR`; the main READ/WRITE builder (3.1); TEST UNIT READY (4); SAN/conflict policy
(2.4, 2.5); the cells marked low in 6.2 and the unread paths in 6.4; the property-0 parser `FUN_14000fb80`.

Contradiction kept: boot-findings 3.2 wrote "which value the MODE SENSE(6)/(10) flag has was not determined"; it is the
bus-type test of section 5. The boot-findings claim that classpnp/disk might use VPD `B0`/`B2` is half true: `B0` and `B1`
yes, `B2` no.

## 10. Process facts

Edits to the Ghidra project: none by this session (no import, no analysis run, no rename, retype, comment, bookmark or
save). No symbol or PDB download. The scripts of section 0 were written to the MCP script folder by the server.
