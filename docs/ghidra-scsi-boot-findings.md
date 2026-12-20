# What the Windows storage stack asks a newly enumerated disk (storport, classpnp, disk)

Status: 2026-12-19. Read-only analysis with the Ghidra MCP (project `hyperv`, programs under `/guest`). Follows
`docs/ghidra-storvsc-findings.md`, whose section 9 listed the minimal read-only-disk responses from memory and left the
boot-time SCSI sequence open. This note answers part of it from the code. Nothing was run, renamed, retyped, commented or
saved; no symbol or PDB download.

Tags: **observed** = read from the decompilation of the named function (constants, compares, stores); **inferred** = follows
from observed facts; **memory** = a name or value I recall from Windows or SCSI headers and did not verify (every such name is
marked). Confidence high / medium / low. Addresses are in the image listed in section 0 (image base `0x140000000`).

## 0. Binaries, method, limits

| Program (project path) | File on disk | Size | Functions after import |
|---|---|---|---|
| `/guest/storport.sys` | `C:\Windows\System32\drivers\storport.sys` | 2,620,808 | 2948 |
| `/guest/Classpnp.sys` (the import kept the capital C) | `...\drivers\classpnp.sys` | 527,688 | 654 |
| `/guest/disk.sys` | `...\drivers\disk.sys` | 155,000 | 182 |
| `/guest/partmgr.sys` | `...\drivers\partmgr.sys` | 241,024 | 438 |

All four are x64 kernel drivers. Imported with `auto_analyze=false`, then one non-dry `run_analysis` each (as the playbook says).
`analysis_status` reported `analyzing: true` for the whole session on `storport.sys` and `Classpnp.sys` (checked again at the
end), so, as in the storvsc note, **no xref or call-graph result was used**. Everything comes from the decompiler (read
through scripts that decompile every function and filter text; no decompiler dumps are kept here). Function names are Ghidra
`FUN_<addr>` names except the exported `Class*` names of classpnp. Version and build were not read.

Not done: `partmgr.sys` was imported but **not read** (the partition manager works on sector data after the disk is up, which is
outside "what does a new disk need to be accepted"). No ATA pass-through probe, no persistent reservation use at boot, no
TEST UNIT READY in the enumeration path were found (section 7). The class-driver read/write builders were not decompiled.

## 1. Order of what storport sends to a new LUN (observed, high unless noted)

The LUN probe is `FUN_14004b3d8` (`0x14004b3d8`). The low-level sender is `FUN_140020020` (`0x140020020`), the INQUIRY CDB
builder `FUN_1401be7d4` (`0x1401be7d4`), the REPORT LUNS builder `FUN_1401be6c4` (`0x1401be6c4`) and its caller
`FUN_14001e340` (`0x14001e340`). Every command is built as an extended SRB (function `0x28`, signature `0x53524258` "XBRS")
when the adapter uses extended SRBs, else as a legacy SRB; the CDB bytes are the same.

Sequence for one address (path, target, lun):

1. **REPORT LUNS** (once per target, to LUN 0) by `FUN_14001e340`: first request with allocation length `0x10`, read the
   list length from bytes 0..3 of the reply, and if the list does not fit re-request with `list_length + 8` bytes. A reply
   that is too short for its own header gives `0xC0000184`; buffer-too-small (`0xC0000023`) from the transport is turned into
   `0xC000000E` (no such device). A target that does not answer REPORT LUNS falls to a loop over LUN numbers (bound `0xFF`);
   which LUN-by-LUN rule applies there was not read (open).
2. **INQUIRY, standard** (page code -1), allocation `0x24` (36), CDB `12 00 00 00 24 00`. Accepted only if the SRB completes
   with `SrbStatus & 0x3f == 1` and **byte 0 of the data is below `0x20`** (peripheral qualifier 0) - `FUN_14006bad0`
   (`0x14006bad0`). Anything else gives `STATUS_UNSUCCESSFUL` and the LUN is not created (the probe ends at `FUN_14004900c`).
3. **INQUIRY VPD page `0x00`** (supported pages), allocation `0xFF`. The reply is scanned by `FUN_140042100` (`0x140042100`),
   which sets flag bits for pages `0x83` (bit 0), `0x80` (bit 1), `0x89` (bit 2), `0xB1` (bit 3), `0xB6` (bit 4). A failure of
   this page is **not fatal** (only `0xC0000017`, no memory, and `0xC0000023` abort the probe).
4. If bit 0: **VPD `0x83`**, allocation `0xFF`; if the page is longer (`page_length + 4`, capped at `0xFFFF`) the call is
   repeated with the larger size (`FUN_14006ba40`, `0x14006ba40`, returns buffer-too-small with the needed size). The page is
   stored unparsed in the LUN object (offset `+0x40`) and parsed later when a client asks for the device-id property.
5. If bit 1: **VPD `0x80`** (unit serial), allocation `0xFF` (`FUN_14006bb70`, `0x14006bb70`: copies the string).
6. If the device type (`byte0 & 0x1f`) is `0` or `0x14` **and** the first inquiry's additional length (byte 4) is above `0x36`:
   a **second standard INQUIRY** with allocation `min(byte4 + 5, 0xFF)` (full data, to read the version-descriptor words at byte
   `0x3a` onwards; `FUN_14003f300`, `0x14003f300`). Medium confidence on the purpose; the data are only used for a flag.
7. If bit 2: **VPD `0x89`** (ATA information), allocation `0x23c`. Only requested if page `0x00` lists it.
8. If device type `0` and bits 3 and 4 are both set (pages `0xB1` and `0xB6` listed): **VPD `0xB1`**, allocation `0x40`
   (`FUN_14006b9d0`: requires page code `0xB1`, page length `0x3c`, and reads a field of byte 8 under mask `0x30` equal `0x10`;
   sets a flag on the LUN). A plain disk that lists neither page skips this.

VPD pages `0xB0` and `0xB2` are **not** requested by storport's probe (the page-0 scan does not even look for them). VPD `0xB1`
needs `0xB6` listed as well to be asked. Whether `classpnp`/`disk` ask `0xB0`/`0xB2` for the TRIM or thin-provisioning
properties was not read (open, section 8).

INQUIRY CDB layout from the builder (`0x1401be7d4`), observed: byte 0 `0x12`; byte 1 bit 0 set (EVPD) and byte 2 = page code
when the page selector is not -1 (`FUN_140020020` stores `(page != -1)` into bit 0 of byte 1 and `page & 0xFF` into byte 2);
bytes 3..4 = allocation length big-endian (byte 3 = high, byte 4 = low; so a 16-bit length); CDB length 6; the command is
refused locally with `0xC00000F4` if the requested length is under `0x24`. SRB flags `0x48` (data in), a time-out of 10 seconds.
(The `10` stored beside the CDB length in the SRB is a time-out value in seconds by position; medium confidence.)

REPORT LUNS CDB layout (`0x1401be6c4`), observed: byte 0 `0xA0`; byte 1..5 zero (select report 0); bytes 6..9 = allocation
length big-endian; byte 10..11 zero; CDB length 12.

## 2. Synthetic sense that storport itself makes (observed, high)

`FUN_14011ee90` (`0x14011ee90`) fills an 18-byte fixed-format sense: byte 0 `0xF0` (valid + response code `0x70`), byte 7 `0x0A`,
key / ASC / ASCQ from its arguments, and sets bit `0x80` (autosense valid) in the SRB status. About thirty callers
(`0x14011d1d4` to `0x1401206c0`) are storport's own command translation (a SCSI-to-ATA/NVMe style layer); they do not run for a
SCSI miniport such as storvsc. For a miniport the sense comes from the miniport (storvsc passes the host's sense through).

## 3. What the class stack does once the LUN exists (classpnp / disk)

### 3.1 READ CAPACITY and the (10)/(16) rule - `ClassReadDriveCapacity` (`0x14001f260`), builder `FUN_140015cf0` (`0x140015cf0`), observed, high

- First request: **READ CAPACITY(10)**, CDB length 10, byte 0 `0x25`, rest zero, **8 bytes** of data.
- The reply is taken as `last_lba` (bytes 0..3, big-endian) and `block_length` (bytes 4..7). **If `last_lba == 0xFFFFFFFF`** the
  driver sets the device flag `+0x280 & 0x20` ("use 16-byte") and repeats with **READ CAPACITY(16)**: CDB length 16,
  bytes `9E 10`, allocation length (bytes 10..13 big-endian) `12`, i.e. only **12 bytes** are requested (8 bytes last LBA, 4
  bytes block length). The flag stays set for the life of the device and also selects 16-byte VERIFY (`0x8F`, versus `0x2F`
  for 10-byte) in `disk.sys` `FUN_1400106d0` (`0x1400106d0`), so it is the "large disk" switch for later CDBs (inferred for
  READ/WRITE, not read there).
- **Short data is retried once and then an error**: if fewer bytes arrive than asked (8, or 12) the call is repeated; if still
  short the status becomes `0x80000011`-class failure (the code stores `-0x7fffffef`, i.e. `0x80000011`). So an answer must carry
  the **full 8 / 12 bytes** and `data_transfer_length` must say so.
- Block length: the value is byte-swapped into the device extension. If the command fails, the driver falls back to 512 bytes
  (shift 9) and 4096 (shift 12) for some media types; an answer must give a **power-of-two block length** (`512` or `4096` are
  the sane values; other values were not tested).
- Medium confidence on the exact failure fallback; high on CDB and sizes.

### 3.2 MODE SENSE and write-protect - `ClassModeSense` (`0x140061bd0`) -> `FUN_140061bf0` -> CDB builder `FUN_140061db0` (`0x140061db0`), `disk.sys` `FUN_140014e30` (`0x140014e30`), observed

- **Write-protect detection**: `disk.sys` calls `ClassModeSense(fdo, buffer 0xC0, page 0x3F)` (all pages) and takes bit 7 of
  **byte 2 of the returned 6-byte-style header** (the DEVICE-SPECIFIC PARAMETER, WP bit `0x80`). Bit set gives
  `STATUS_MEDIA_WRITE_PROTECTED` (`0xC00000A2`); a reply of zero bytes gives `0xC0000001`. High confidence.
- The builder uses **MODE SENSE(6)** (byte 0 `0x1A`, CDB length 6, byte 2 = `(page & 0x3F) | (page_control << 6)`, byte 3 =
  sub-page, byte 4 = allocation length) when the flag at `*(fdo_ext + 0x480) + 0x26` is zero, otherwise **MODE SENSE(10)** (byte 0
  `0x5A`, CDB length 10, byte 1 with bit `0x10` cleared, byte 2 as above, byte 3 sub-page, byte 8 = allocation length). Which
  value that flag has for a fresh disk was **not determined**; the safe answer is to implement **both**.
  `ClassModeSenseTranslate` (`0x14001bde0`) turns a 10-byte header into the 6-byte layout (header byte 3 of the 10-byte reply
  becomes the device-specific byte 2 of the 6-byte layout), so the WP bit is **byte 3 of a MODE SENSE(10) reply** and **byte 2
  of a MODE SENSE(6) reply**. Medium confidence on the translation detail.
- Other mode pages: page `0x1C` (informational exceptions, failure prediction) is asked by `disk.sys` (`FUN_14000f5ac`
  `0x14000f5ac`, `FUN_140012804` `0x140012804`) and a missing page gives an error that only turns failure-prediction off; it is
  not needed for acceptance (inferred from the error handling, medium).
- No other mode page is requested by name in the functions read (caching page `0x08` was not found; open).

### 3.3 Sense and SRB status interpretation - `ClassInterpretSenseInfo` (`0x140011000`), observed in part, **low to medium**

The function is large (about 1,700 decompiled lines) and was only partly followed. What is established:

- Sense is read in fixed format (`byte0 & 0x7f` in `0x70..0x73` is accepted; descriptor format `0x72/0x73` is also handled);
  key is `byte2 & 0x0F`, ASC at byte 12, ASCQ at byte 13 (compares on `0x24`, `0x20`, `0x21`, `0x28`, `0x29`, `0x2A`, `0x3A`,
  `0x3F`, `0x55`, `0x5A`, `0x04`, `0x0D`, `0x27` were seen against a variable named by position; mapping name to code below is
  partly **memory**).
- **SrbStatus first** (`SrbStatus & 0x3F`): `1` success; `0x04` (error) gives `STATUS_IO_DEVICE_ERROR` (`0xC0000185`);
  `0x20` and `0x21` give `0xC000000E` (no such device; memory of `srb.h`: invalid LUN / invalid target); `0x12` (data overrun)
  gives `0xC000003C` **unless** the opcode is MODE SENSE(6)/(10) or INQUIRY and the transferred length is at least the length the
  data itself claims (header byte 0 + 1, or byte 4 for INQUIRY, or bytes 7..8 for MODE SENSE(10)); then the result is success.
  This makes a short reply to INQUIRY and MODE SENSE acceptable when `SrbStatus` is `0x12` and the data are self-consistent.
  `0x0E` passes through; any value above `0x38` is mapped to a retry-class status `0xC004000B`. High confidence for the
  listed codes, low for the unlisted ones.
- **Check Condition** (`ScsiStatus 2`) key handling observed: key `5` (ILLEGAL REQUEST) with ASC `0x24` (invalid field in CDB)
  gives `STATUS_INVALID_DEVICE_REQUEST` (`0xC0000010`) and is **not retried**; key `7` (DATA PROTECT) on a write opcode
  gives `STATUS_MEDIA_WRITE_PROTECTED` (`0xC00000A2`), with ASC `0x27` taking an extra path (a write-protect notification);
  key `0xB` (ABORTED COMMAND) gives `0xC0000185` (also as retried); key `2` (NOT READY) with ASC `0x04` is retried with a
  delay while key `2` with ASC `0x3A` (medium not present) fails; key `6` (UNIT ATTENTION) with ASC `0x28`/`0x29`/`0x2A`
  was seen with special-cased results (media change / reset / parameters changed) and **is retried**; key `0x0D`
  (volume overflow) and `0x0A` give success-class status. Which exact (key, ASC, ASCQ) the code **retries** and how many times
  was not recovered (retry count is held in a field set by the caller, `0x14001cb..`-style trace points were ignored). Low
  confidence on the retry matrix; do not implement from this list as if it were complete.
- Practical consequence for a responder: for commands it does not support, return `CHECK CONDITION` with key `5`, ASC `0x20`
  (invalid command operation code) or `0x24`; both end as a non-retried invalid-request status. Key `5` with ASC `0x20` was
  seen in the dispatch; that it is not retried is inferred (medium).

## 4. Device identity (what makes the disk "present" with a stable identity), observed + inferred

- Present = the standard INQUIRY returned PQ 0 (section 1 step 2). Device type `0` (direct access) or `0x14` (host-managed zoned)
  is what makes `disk.sys` attach (inferred from type checks in step 6; `disk.sys` start path not read in full).
- **Device-instance strings** are built in storport from the INQUIRY text. Formats present in the image (UTF-16 strings, read
  with a script): `SCSI\%hs%8.8hs%16.16hs%4.4hs` (device-type name, vendor 8, product 16, revision 4; at `0x140159e98`),
  `SCSI\%hs%8.8hs%16.16hs`, `SCSI\%hs%8.8hs%40.40hs` and `...%8.8hs` (a 40-character product variant at `0x140159ed8` and
  `0x140159f08`), `SCSI\%hs&Ven_%hs&Prod_%hs` (`0x140159db8`), and for virtual machine LUNs `SCSI\VMLUN%8.8hs%16.16hs%4.4hs`
  (`0x140159d48`), `SCSI\VMLUN&Ven_%hs&Prod_%hs` (`0x140159ce8`) and `SCSI\VMLUN`. Vendor is INQUIRY bytes 8..15, product bytes
  16..31, revision bytes 32..35 (SPC layout; memory for the byte positions, the field widths are the format strings). Which
  format applies to which device was not traced (the selecting function was not read). An unusual vendor/product string is
  therefore stable only if the string is constant: **do not vary INQUIRY text between boots**.
- **Unique identity**: the VPD `0x83` page is stored whole (section 1 step 4) and returned to clients as the device-id
  descriptor; classpnp/disk/partmgr use it for the disk signature/"unique id" (partmgr part **not read**; inferred from the
  string `DeviceIdentifierPage` at `0x1401612c8` and the registry value `SerialNumber` at `0x1401611b0`). The designator
  selection rules (type, association, which designator wins) are **open**: the parsing happens when a client issues
  `IOCTL_STORAGE_QUERY_PROPERTY` for the id property, and that code was not located.
- Serial: VPD `0x80` is stored with the LUN (`FUN_14006bb70` copies the string); `SerialNumber` registry value above. A disk
  without VPD `0x83` and `0x80` is still enumerated, but then only the INQUIRY text identifies it (inferred from step 3 and 4
  being optional).

## 5. Response table (what to answer; **source function**)

| Command | CDB pattern (hex) | Response layout | Source | Confidence |
|---|---|---|---|---|
| REPORT LUNS | `A0 00 00 00 00 00 <len32 BE> 00 00` (12 bytes) | first call asks `0x10` bytes: `u32 BE list_length` (8 per LUN), 4 reserved, then 8-byte LUN entries (LUN 0 = all zeros); must fit `list_length + 8`; second call asks `list_length + 8` | `0x1401be6c4`, `0x14001e340` | high (CDB), medium (reply) |
| INQUIRY standard | `12 00 00 <hi> <lo> 00` (6 bytes), length `0x24` first, then `min(byte4+5, 0xFF)` | byte 0 `0x00` (PQ 0, type 0 disk), byte 1 RMB 0, byte 2 version, byte 3 response data format 2, byte 4 additional length (>= `0x1F`; above `0x36` triggers a full re-read), bytes 8..15 vendor, 16..31 product, 32..35 revision; fill 36 bytes | `0x1401be7d4`, `0x14006bad0`, `0x14003f300` | high |
| INQUIRY VPD `0x00` | `12 01 00 00 FF 00` | `00 00 00 <n>` then `n` page codes; list `0x83` and `0x80` (and no `0x89`, `0xB1`, `0xB6` unless you implement them) | `0x140042100` | high |
| INQUIRY VPD `0x83` | `12 01 83 00 FF 00`, repeated with the larger size if `page_length + 4 > 0xFF` | `00 83 <len16 BE>` then designators; stored whole | `0x14006ba40` | high (CDB, stored whole), low (designator rules) |
| INQUIRY VPD `0x80` | `12 01 80 00 FF 00` | `00 80 00 <n>` then `n` serial characters | `0x14006bb70` | medium |
| INQUIRY VPD `0x89` | `12 01 89 00 3C 02` (allocation `0x23c`) | only if page `0x00` listed it | `0x14006b8f0` | medium |
| INQUIRY VPD `0xB1` | `12 01 B1 00 40 00` | only if pages `0xB1` and `0xB6` are listed; requires page length `0x3C` | `0x14006b9d0` | medium |
| READ CAPACITY(10) | `25 00 00 00 00 00 00 00 00 00` | 8 bytes: `u32 BE last_lba`, `u32 BE block_length`; `0xFFFFFFFF` as last_lba switches to (16) | `0x140015cf0`, `0x14001f260` | high |
| READ CAPACITY(16) | `9E 10 00 00 00 00 00 00 00 00 00 00 00 0C 00 00` | 12 bytes asked: `u64 BE last_lba`, `u32 BE block_length`; the full 32-byte layout is not needed | same | high (CDB, size) |
| MODE SENSE(6) | `1A 00 <pc|page> <sub> <alloc> 00` with page `3F`, alloc `0xC0` | 4-byte header `len, medium type, device-specific (bit 7 = WP), block-descriptor length`, then pages; return at least 4 bytes | `0x140061db0`, `0x140014e30` | high |
| MODE SENSE(10) | `5A 00 <pc|page> <sub> 00 00 00 00 <alloc> 00` | 8-byte header; device-specific is **byte 3**; translated to the 6-byte form by `0x14001bde0` | same | medium |
| MODE SENSE page `0x1C` | as above, page `1C` | optional; failure disables failure prediction only | `0x14000f5ac`, `0x140012804` | medium |
| SYNCHRONIZE CACHE(10) | `35 ...` (10 bytes) | no data; a read-only disk may complete with success | `disk.sys` `0x140001750`, classpnp `0x1400052f0` | medium |
| START STOP UNIT | `1B ...` (6 bytes) | no data; success | `ClassSendStartUnit` `0x140020170` | medium |
| PREVENT ALLOW MEDIUM REMOVAL | `1E ...` | no data; fixed disks may fail with ILLEGAL REQUEST (not retried) | `disk.sys` `0x140001010` | low |
| VERIFY(10)/(16) | `2F` / `8F` (16 selected by the large-disk flag) | no data | `0x1400106d0` | medium |
| MODE SELECT(6) | `15 ...` | optional | `disk.sys` `0x140016ce0` | low |
| unsupported command | any | CHECK CONDITION (`ScsiStatus 2`, `SrbStatus 0x84`), fixed sense `70 00 05 00 00 00 00 0A 00 00 00 00 20 00 ...` (key 5, ASC `20` or `24`) | `0x140011000`, `0x14011ee90` | medium |

For the miniport-side framing (what `SrbStatus`, `ScsiStatus`, `data_transfer_length`, sense length limits the storvsc
completion accepts) use `docs/ghidra-storvsc-findings.md` section 3 (not changed here): `data_transfer_length` never above the
request, sense at most `0x14` bytes, `byte 23` zero.

## 6. Minimal accept set (what the code supports, not a tested boot)

To make a disk appear with a stable identity: REPORT LUNS (or fail it and rely on the LUN loop), INQUIRY standard with PQ 0 /
type 0 and constant vendor/product/revision, VPD `0x00` listing `0x83` (and `0x80`), VPD `0x83` with at least one designator,
READ CAPACITY(10) (and (16) if the disk exceeds 0xFFFFFFFE sectors), MODE SENSE with a valid header (WP bit per the intended
mode). For read-only: set WP bit 7 in the device-specific byte of MODE SENSE; writes also fail with key `7` (DATA PROTECT),
which maps to the same media-write-protected status. READ/WRITE/SYNCHRONIZE CACHE are ordinary data commands after that.

## 7. Not found / open

- **TEST UNIT READY**: no `00 00 00 00 00 00` TUR was found in the enumeration path (storport probe) or in the class code read.
  `ClassInitializeTestUnitPolling` (`0x14001d440`) is exported but not read. Open.
- **ATA pass-through (`0x85`/`0xA1`)**: not seen outside storport's own translation layer (section 2). Not used for a SCSI
  virtual disk.
- **PERSISTENT RESERVE IN/OUT (`0x5E`/`0x5F`)**: opcode `0x5F` stores were found in storport at `0x140093274`, `0x1400946a8`,
  `0x1400c7b10` (only the opcode; callers not read). Not part of enumeration; low confidence that they are PR commands.
- **READ/WRITE CDB builders** in classpnp (`ClassBuildRequest` `0x140036820`, `ClassSplitRequest` `0x140036c30`): not read. 6/10/16
  choice is inferred from the large-disk flag only.
- **Retry matrix** of `ClassInterpretSenseInfo` (section 3.3), the time-outs and retry counts.
- **Designator selection** from VPD `0x83` and the disk signature/id rules (partmgr and the property-query path).
- **MODE SENSE(6) vs (10) default** for a new disk (flag at `fdo_ext->+0x480->+0x26`).
- **VPD `0xB0`/`0xB2` and the caching mode page** in classpnp/disk.
- `partmgr.sys`: imported, not read. A real Windows guest trace of the first commands would settle most of the above.

## 8. Process facts

Edits to the Ghidra project: four `import_file` calls (read-only, into `/guest`, `auto_analyze=false`) and one `run_analysis` per
program. Scripts written by the MCP server to `C:\Users\<user>\ghidra_scripts`: `PbCdbScan1`, `PbDiskLen1`, `PbDiskDump2`,
`PbCdbScanD1`, `PbStorScan1`..`PbStorScan4`, `PbStorDump3`..`PbStorDump6`, `PbClsDump7`, `PbClsDump8`, `PbClsDump10`, `PbDiskDump9`,
`PbStorUtf1`, `PbClsScan11` (all call getters and the decompiler only). No refusal from Ghidra or any safeguard.
