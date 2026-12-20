# The netvsc.sys receive validators with symbols applied, and what they mean for the responder (2026-12-20)

Status: **from decompile** (Ghidra 12.0.4, project `hyperv`, program `/guest/netvsc.sys`, image base `0x140000000`), nothing
observed on a running Windows guest. This pass closes open question P5 of `docs/ghidra-netvsc-datapath-findings.md` (section
1.3, mismatch X1) with a **disassembly** reading, and corrects two details of that note. The binary was imported read-only from
`C:\Windows\System32\drivers\netvsc.sys` (no copy kept in any repository); the PDB `NetVsc.pdb` (GUID+age
`58B2BCF1B04C872330D75481BA9B2E491`, equal to the program's recorded PDB GUID and age) gave the names. The PDB is
public-only: names and addresses, no types, locals or parameters, so every parameter below is still `param_N` in the
decompiler. No decompiler text is reproduced; conditions are quoted only as short expressions. No rename, retype or
comment was made in Ghidra beyond the PDB application itself.

Words: **from decompile** = read in the decompiled C or in the disassembly of the named function; **inferred** = follows from
those facts and what the code is for; **not seen** = looked for and not found.

## 1. The functions, now named

| Address | Name (PDB) | Role | Old label |
|---|---|---|---|
| `0x140001440` | `NvscKmclProcessPacket` | VMBus packet callback; NVSP type `0x6b` (transfer-page receive) goes to the RNDIS layer | `FUN_140001440` |
| `0x1400018c0` | `RndisMIndicateReceive` | validates the whole RNDIS message, refreshes the keepalive stamp, dispatches by type | `FUN_1400018c0` |
| `0x1400044c4` | `RndisFormatsGuestValidateRndisNetVscMessage` | outer validator (type, length) | `FUN_1400044c4` |
| `0x14000529c` | `ValidateRndisNetVscMessageContainer` | per-type body validator switch | `FUN_14000529c` |
| `0x14000bf60` | `ConvertMdlToNbl` | the data path: PACKET_MSG header check, then the body validator, then NBL construction | `FUN_14000bf60` |
| `0x1400037c8` | `ValidateRndisPacketNetVsc` | the PACKET_MSG header validator (EverParse-generated) | `FUN_1400037c8` |
| `0x1400046bc` | `ValidateMaybeFirstPerPacketInfo` | PPI entry; empty is accepted | `FUN_1400046bc` |
| `0x140004168` | `ValidateRndisPerPacketInfoNetVsc` | one PPI record | `FUN_140004168` |
| `0x14000c870` | `ReceivePacketMessage` | per-type handler for type 1; calls `ConvertMdlToNbl` per chained MDL | `FUN_14000c870` |
| `0x140001bb8` | `ValidateNvspNetVscDataMessages` | NVSP types `0x6b`, `0x80`, `0x81`, `0x86`, `0x87` | `FUN_140001bb8` |
| `0x140002238` | `ValidateNvsp1MessageSendRndisPacket` | NVSP `0x6b`: channel type, section index, section size, only sized | `FUN_140002238` |
| `0x14002edb4` / `0x14002efc4` | `ValidateNvsp1MessageSendReceiveBufferComplete` / `ValidateNvsp1ReceiveBufferSection` | `RECV_BUF_COMPLETE` and its sections | `FUN_14002edb4` / `FUN_14002efc4` |
| `0x14001499c` | `NvscVersion1HandleSendReceiveBufferCompleteMessage` | what the guest does with that message | `FUN_14001499c` |
| `0x14000e1b4` | `ValidateNvsp1MessageSendSendBufferComplete` | `SEND_BUF_COMPLETE` | `FUN_14000e1b4` |
| `0x14000dd90` | `ValidateNvspMessageInitComplete` | NVSP `INIT_COMPLETE` | `FUN_14000dd90` |
| `0x140030b20` / `0x140002d60` | `ValidateRndisInitializeComplete` / `ValidateRndisQueryComplete` | control completions | `FUN_140030b20` / `FUN_140002d60` |
| `0x14003025c` | `ValidateRndisIndicateStatus` | INDICATE_STATUS body | `FUN_14003025c` |

The generated validators report failures through `DefaultErrorHandler` with the struct and field names as strings
(`"_RNDIS_PACKET_NetVSC"`, `"Padding"`, `"firstPerPacketInfo"`, ...); the guest logs them (WPP), nothing is returned to the host.

## 2. P5 is real (from decompile, confirmed in the disassembly)

`ConvertMdlToNbl` (`0x14000bf60`) checks, for each message, that the MDL holds at least 4 bytes, the type is 1, the next dword
(`MessageLength`, at +4) is `>= 0x2c` **and equal to the MDL's byte count** (range length). It then calls
`ValidateRndisPacketNetVsc` with `ECX = MessageLength - 0x2c` (instruction `ADD ECX,-0x2c` at `0x14000c0dc`, the call at
`0x14000c10a`), `R8D = 0x21c`, `DL` = a "first message of the packet" flag, the message pointer, the MDL byte count and start
position 8.

In `ValidateRndisPacketNetVsc` (`0x1400037c8`) the first argument is kept in `R12D`. With `L = MessageLength - 0x2c` the
conditions are, in the order they run (offsets are from the start of the RNDIS message):

| # | Condition | Evidence (address) |
|---|---|---|
| V0 | `L >= 0x24`, so `MessageLength >= 0x50` | `CMP ECX,0x24 / JC` at `0x140003804` |
| V1 | `DataOffset (+0x08) >= 0x24` | `CMP R9D,0x24` at `0x14000384b` |
| V2 | `DataLength (+0x0c) <= L` **and** `DataOffset <= L - DataLength` | `CMP R12D,ECX` at `0x14000387b`; `SUB EAX,ECX` / `CMP EAX,R9D` at `0x140003884`..`0x140003889` |
| V3 | for the first message of a packet: `DataLength >= 6` | `TEST DL,DL` / `CMP ECX,6` at `0x140003895`..`0x14000389c` |
| V4 | `OOBOffset (+0x10) == 0`, `OOBLength (+0x14) == 0`, `NumOOB (+0x18) == 0` | three `CMP [..],R10D(=0)` |
| V5 | `PPIOffset (+0x1c)` and `PPILength (+0x20)` both 0, **or** all of: `PPIOffset >= 0x24`, `PPILength <= L`, `PPIOffset <= L - PPILength`, `PPIOffset + PPILength <= DataOffset`, `PPILength <= 0x21c` | `0x1400039a2`..`0x1400039f0` |
| V6 | `VcHandle (+0x24) == 0` | `CMP [RAX+R8],R10D` at `0x140003a34` |
| V7 | then `PPIOffset - 0x24` padding bytes are skipped and the first PPI record is validated with size `PPILength` | `0x140003cd5`.. call `0x1400046bc` |

V2 is P5. Read literally, `DataOffset + DataLength <= MessageLength - 0x2c`. Data ends at byte `8 + DataOffset + DataLength` of
the message, so the message must be at least **`0x24` bytes longer than the end of the data** (and `MessageLength` must still
equal the range length exactly, V-length rule of the container below). A tight message (`MessageLength = 0x2c + frame`,
`DataOffset = 0x24`) has `DataOffset + DataLength = 0x24 + frame` against `L = frame` and **fails V2**; so does any tight message
that carries PPI bytes. The same bound is applied to the PPI (V5): the PPI must end at least `0x24` bytes before the end of the
message.

What the guest does on a failure: `ConvertMdlToNbl` returns `0xC001000F` (the code at `0x14000c538`, `0x14000c785`..), the
range is consumed, nothing reaches NDIS, and the packet is dropped through `NvscReportPacketDrop`
(`ReceivePacketMessage`, path with `0xe0003003`, counter at context +0xae block `+0x28`).

Why this does not look like a misreading of the operand: the first-argument compare `L >= 0x24` (V0) only makes sense for a
"bytes remaining after the fixed header" argument, and the disassembly shows both the `-0x2c` at the call site and the use of the
unsubtracted `R12D` in V2. What stays **unconfirmed** is the premise behind it: that the real Hyper-V host's messages carry
`>= 0x24` spare bytes (they would have to for production Windows guests to receive anything, so they do, but no byte of a real
host message has been seen here). The model in `crates/hvworker-netvsc/tests/windows_datapath.rs` (`guest_validate(.., p5_literal)`)
already uses exactly V2 as its `p5_literal` clause; V2 is now the reading to trust.

## 3. Other conditions from the receive path

| # | Condition | Function | Notes |
|---|---|---|---|
| R1 | A range is rejected unless the MDL holds `>= 4` bytes, type is `1`, `MessageLength >= 0x2c`, `MessageLength == MDL byte count` | `ConvertMdlToNbl` | the same as F1 of the datapath note |
| R2 | Other types: outer validator `RndisFormatsGuestValidateRndisNetVscMessage` needs `>= 4` bytes; type 1 must be the first/only MDL of the chain else only type 1 is allowed (`param_2` is `Next == NULL`); `MessageLength >= 8`; `MessageLength == received length`, except a type 7 whose length field is exactly `0x14` | `0x1400044c4` | confirms F1, adds: a chained MDL (`Next != NULL`) may only carry a PACKET_MSG |
| R3 | INITIALIZE_C: body length exactly `0x2c` (so `MessageLength == 0x34`), the dword at +0x10 equals 1 | `ValidateRndisInitializeComplete` | hvworker's `init_c` is 0x34 with major 1 |
| R4 | INITIALIZE_C additionally, **only when the isolation flag at context+0x1e0 is set** (it is set per VM, not here): +0x18 == 0, +0x1c == 8, +0x20 == `0xEFFFFFFF`, +0x24 == 3, +0x28 == 0, +0x2c == 0 | same | meaning of the numbers not established; irrelevant while the flag is clear |
| R5 | QUERY_C, with `B = MessageLength - 8`: `B >= 0x10`, `InformationBufferLength (+0x10) <= B`, `InformationBufferOffset (+0x14) <= B - InformationBufferLength`, `InformationBufferOffset >= 0x10` | `ValidateRndisQueryComplete` | note the asymmetry with V2: here the limit is `MessageLength - 8`, so a tight QUERY_C (`offset 0x10`, info right after) passes; only the PACKET_MSG limit is `MessageLength - 0x2c` |
| R6 | `RECV_BUF_COMPLETE`: status dword at +4 must be exactly `1`; the section list is a whole number of 0x10-byte entries; each entry has `Offset == 0`, `SubAllocSize` in `1..=param`, and `EndOffset == SubAllocSize * Count` with the product below `0xffffffff` | `0x14002edb4`, `0x14002efc4` | the guest handler then needs a non-empty list, `EndOffset <=` its receive buffer size (context +0x150), and a message of at least the version row's size |
| R7 | `SEND_BUF_COMPLETE`: `SectionSize` non-zero and a multiple of 8; the status dword is not examined by the validator | `0x14000e1b4` | 6144 is fine |
| R8 | NVSP `INIT_COMPLETE`: three dwords after the type, only sized (`Deprecated`, `MaximumMdlChainLength`, `Status`) | `0x14000dd90` | the handler decides on status; a refusal makes the guest try the next version (datapath note) |
| R9 | NVSP `0x6b`: `ChannelType`, `SendBufferSectionIndex`, `SendBufferSectionSize` only sized | `0x140002238` | no range or count limit: the transfer-page descriptor is not validated beyond the section walk (datapath note D1 to D3) |
| R10 | Type 7 (transfer-page) range walk: for each range the guest takes the first section whose `EndOffset` is above the range offset and divides by `SubAllocSize` to pick the slot's pre-built MDL; the section's `Offset` is not subtracted before the compare, the range byte count is **not** compared with `SubAllocSize` (normal mode) | `NvscKmclProcessPacket` | a range longer than a slot is trusted; hvworker's `publish_section` must never publish one |

## 4. How `crates/hvworker-netvsc` differs, and which differences matter

Compared with the current source (`data.rs`, `lib.rs`, `responder.rs`, `messages.rs`) and the tests (`windows_datapath.rs`).

| # | Difference | Matters? |
|---|---|---|
| D1 | `trailing_pad` defaults to 0 (`NetvscResponder::with_trailing_pad`), and `P5_MIN_TRAILING_PAD` is `0x24` | **Yes.** With V2 confirmed, a tight message is dropped by a Windows guest. Under `NetProfile::WindowsShaped` the default must be a pad of at least `0x24` (the minimum that satisfies V2 with `DataOffset = 0x24`). The Linux profile must stay unpadded |
| D2 | `MAX_INJECT_FRAME = RECV_SECTION_SIZE - 0x2c = 1684` | **Yes under the Windows profile.** With the pad the largest frame is `1728 - 0x2c - 0x24 = 1648`; a 1664 to 1684 byte frame would be dropped as `inject_pad_dropped`. Ordinary 1514-byte frames still fit |
| D3 | `guest_validate`/`validate_packet` model: PPI bound is `PPIOffset in 0x24..0x21d` | **Yes (a modelling error).** The `0x21c` limit applies to **`PPILength`** (the field at +0x20), not to the offset; the offset only has to be `>= 0x24`. Datapath note P3's "PPIOffset ... `< 0x21d`" has them swapped |
| D4 | The model lacks V0 (`MessageLength >= 0x50`), V3 (`DataLength >= 6` for the first message) and the PPI-versus-`L` bounds of V5 | Low for the responder (it builds `DataLength >= 14` and no PPI), but the model is the evidence base for the fuzz tests, so it should carry them |
| D5 | `media_indicate` builds `{7, 0x14, status, 0, 0}` | No difference: R2 accepts a length field of exactly `0x14` for type 7 whatever the range size, and a media message has no PPI (no V2 problem: INDICATE is not a PACKET_MSG) |
| D6 | `init_c` writes DeviceFlags 1 and Medium 0 | No difference in the normal mode (R3); only the isolation-flag checks of R4 would object, and the flag is clear in an ordinary guest |
| D7 | The responder publishes one message per range | No difference: a chained MDL may carry only PACKET_MSGs (R2), and chaining needs the internal PPI type-1 flag bits, which hvworker never sets |
| D8 | `RECV_BUF_COMPLETE`: one section at offset 0, sub-allocation 1728, status 1 | Matches R6 (offset 0, `EndOffset = count * size`). Make sure the section count times 1728 stays `<=` the receive buffer the guest registered (context +0x150), else the handler refuses the list (**inferred** from `NvscVersion1HandleSendReceiveBufferCompleteMessage`) |
| D9 | `SEND_BUF_COMPLETE` section size 6144 | Matches R7 |

## 5. Proposed code and test changes for a later agent

1. `crates/hvworker-netvsc/src/responder.rs`: under `NetProfile::WindowsShaped`, make the effective pad
   `max(self.trailing_pad, P5_MIN_TRAILING_PAD)` (or change the field's default to `P5_MIN_TRAILING_PAD` for that profile and keep
   `with_trailing_pad` as an override that may only raise it). Keep `LinuxObserved` byte-for-byte unchanged. Update the comment
   in `lib.rs` and the doc of `with_trailing_pad` ("whether the guest needs it is unconfirmed" becomes "from decompile:
   needed, see `docs/netvsc-validator-ghidra-2026-12-20.md`").
2. `crates/hvworker-netvsc/src/lib.rs`: add a constant for the effective Windows-profile frame limit
   (`RECV_SECTION_SIZE - RNDIS_PACKET_HEADER - P5_MIN_TRAILING_PAD`, 1648) and make `inject_frame` refuse a longer frame under
   that profile instead of counting `inject_pad_dropped` later (keep the counter for a pad above the minimum).
3. `crates/hvworker-netvsc/tests/windows_datapath.rs`:
   - turn `p5_literal` into the only mode (the `false` branch no longer describes the guest) and make
     `rndis_packet_msg_passes_the_windows_body_checks` assert V0..V6 for every published frame, including `range_len == 0x2c +
     len + 0x24` and `MessageLength == range_len`;
   - rename `p5_tight_packet_msg_limit_is_unconfirmed` to say the tight message is rejected by V2, keep the pad table
     (`0x23` fails, `0x24` passes) and assert the Windows profile no longer publishes a tight message by default;
   - rewrite `trailing_pad_is_off_by_default_and_applies_to_the_windows_profile_only` (the default is now `0x24` for the Windows
     profile, 0 for the Linux profile; the clamp and the `inject_pad_dropped` cases stay);
   - fix the PPI clause of `validate_packet` (D3: `PPILength <= 0x21c`, `PPIOffset >= 0x24`, `PPIOffset + PPILength <= DataOffset`,
     both `<= L` as in V5) and add V0 and V3 (a 5-byte frame is outside `MIN_FRAME` anyway, so add a model-only case);
   - one mutation check each: a tight message must fail V2, `DataLength` 5 must fail V3, a `PPILength` of `0x21d` must fail V5.
4. `crates/hvworker-netvsc/src/data.rs` (`parse_rndis_data`, the guest-to-host direction): no change from this pass. Windows sends
   `MessageLength = 0x2c + PPI + DataLength` without slack (datapath note section 2.1), which the existing parser accepts.
5. Add a test that a `RECV_BUF_COMPLETE` the responder builds passes R6 (offset 0, status 1, `EndOffset == count * size`) and
   a `SEND_BUF_COMPLETE` passes R7 (non-zero multiple of 8), as model assertions beside `every_message_hvworker_publishes_passes_the_guest_validator`.
6. Add R5 to the model: `query_c` writes the offset `0x10` at +0x14 and its info at 0x18, which satisfies it with no slack
   (`0x10 + n <= (0x18 + n) - 8`); a test with offset `0xf` or an info length that overruns by one byte must fail the model.
7. A real-guest run is still needed to settle V2 against the host's own messages; the one-switch experiment is `with_trailing_pad(0)`
   on a Windows guest and the guest's drop counter (`NvscReportPacketDrop` path), which is expected to count every frame.

## 6. What this pass did not do

- No Windows guest ran; V2 is from the binary only.
- `ValidateRndisIndicateStatus`/`ValidateRndisIndicateStatusBuffer` were not re-read; their datapath-note entries (I1 to I3) stand.
- The chained-message mechanism (internal PPI type 1) was not decoded again.
- Ghidra's auto-analysis finished for `netvsc.sys` (listing populated); the other programs imported in this pass did not finish
  (see `docs/ghidra-symbols-2026-12-20.md`, update), so call-graph tools are unreliable there.

## 7. storvsc.sys, same pass (from decompile)

Program `/guest/storvsc.sys`, PDB `storvsc.pdb` (`4176538BB78DBC1518E75A725F9030B71`, matches the program), 115 functions, listing
not disassembled (auto-analysis never ran to completion for it, as in the 2026-12-19 pass), so only the decompiler was used.
Names now available, with the old label of `docs/ghidra-storvsc-findings.md` in brackets:

| Address | Name | Old label |
|---|---|---|
| `0x14000585c` | `StorChannelEstablishCommunications` | `FUN_14000585c` |
| `0x1400063bc` | `StorChannelSendSyntheticVstorPacket` | `FUN_1400063bc` |
| `0x140001800` | `StorChannelKmclPacketCompletionRoutine` | `FUN_140001800` |
| `0x140001010` | `VscSrbCompletion` | `FUN_140001010` |
| `0x140001bf0` | `VscStartIO` | `FUN_140001bf0` |
| `0x140002860` / `0x140002a50` | `StorChannelSendSrbRequest` / `StorChannelInitSrbRequest` | `FUN_140002860` / `FUN_140002a50` |
| `0x140005d50` | `StorChannelKmclEvtProcessPacket` | `FUN_140005d50` |
| `0x140004360` | `VscChannelEventNotification` | `FUN_140004360` |
| `0x1400046c0` | `VscPostProcessInquiryCommand` | `FUN_1400046c0` |
| `0x14000e0d0` | `VscFindAdapter` | `FUN_14000e0d0` |
| `0x14000f2ac` | `StorChannelOpen` | `FUN_14000f2ac` |
| `0x140006458` | `StorGetStartOffsetWithinMdl` | `FUN_140006458` |

Re-read with the names, every fast-fail condition of the earlier note is confirmed: a completion with a non-negative status and a
payload under `0x30` bytes (`StorChannelKmclPacketCompletionRoutine`, `CMP .. 0x30`, then `int 0x29` code `0x3a`);
`data_transfer_length` above the request's own length (`VscSrbCompletion`); `sense_info_length` above `0x14` when
`scsi_status == 2`; a version reply whose `u16` at offset 12 differs from the offer; `max_transfer_bytes` outside
`1..=0x800000` (`StorChannelEstablishCommunications`, reply offset 0x18).

Checks with no counterpart in `StorProfile::WindowsShaped` that the current source does not enforce or assert:

1. **Completion bytes 17 to 19 and 23 on an INQUIRY.** `VscSrbCompletion` calls `VscPostProcessInquiryCommand` for a completed
   CDB opcode `0x12`; that function reads the completion's packet byte 23 (`vm_srb + 0xb`) and, only if bit 0 is set, requires
   `path_id` (byte 17) `< 8`, `target_id` (18) `< 2`, `lun` (19) `!= 0xFF`, else it fast-fails. `completion()` in `storvsc.rs`
   leaves all four bytes zero, which is safe; nothing **asserts** it. Proposed test: every completion the responder and
   `disk.rs` build (all opcodes, success, CHECK CONDITION, absent target) has byte 23 bit 0 clear.
2. **`SrbStatus` 8 triggers a bus rescan.** `VscSrbCompletion` calls `StorPortNotification(7)` (throttled to once per 60000 time
   units, 100 ns each) for a completion whose status is exactly `0x08`. hvworker never produces `0x08` today (absent target uses
   `SRB_INVALID_LUN` 0x20 and the disk path uses 1 or 0x84), but a future "no device" answer must not use it by accident.
   Proposed test: the set of `srb_status` values the responder can emit is `{0x01, 0x20, 0x84}` and excludes `0x08`.
3. **`sense_info_length` is read only when `scsi_status == 2`**, and descriptor-format sense (response code `0x72`/`0x73`) is
   converted to fixed format by the guest. The current builder emits fixed-format `0x70` only; there is no gap, but a test that
   `sense_info_length == 0` for every non-CHECK-CONDITION completion would pin the other side.
4. **Request side.** The guest only ever sends `path_id < 8`, `target_id < 2`, `lun != 0xFF` (local rejection in `VscStartIO`);
   `cdb_length` is copied as `min(cdb_length, 16)`; the GPA-direct form always has exactly one range (flag bit 2 always set).
   The responder already answers any address as an absent target and requires one range, so no validation is missing; if a
   request with another address ever arrives it did not come from this driver, and counting it (`dropped_srb` or a new counter)
   would be informative. Low priority.
5. **Hypervisor feature bit `0x0040000000000000`** (bit 54 of the first qword of `HviGetHypervisorFeatures`): when the guest sees
   it set, it allocates a bounce buffer of `max_transfer_bytes` and fails the init if that fails. Not a host-side validation;
   noted because the responder's `max_transfer_bytes` (0x10000) is what is allocated. Which CPUID leaf feeds this was not traced.

No deviation was found that makes `StorProfile::WindowsShaped` wrong; the additions are assertions (items 1 to 3) and an optional
counter (item 4). Nothing in `storvsc.sys` was found that contradicts `docs/ghidra-storvsc-findings.md`.

## 8. Implemented (2026-12-20, from decompile; no Windows guest run)

Sections 5 and 7 were applied. Every conclusion below is **from decompile; no Windows guest run**: nothing here was observed
against a real guest.

- `NetProfile::WindowsShaped` now pads every injected frame message to at least `P5_MIN_TRAILING_PAD` (0x24) spare bytes
  after the data, with `MessageLength` equal to the range length (`max(with_trailing_pad, 0x24)`; the knob can only raise it).
  `LinuxObserved` is unchanged (tight, `linux_golden*` untouched).
- Under the Windows profile `inject_frame` refuses a frame over `MAX_INJECT_FRAME_WINDOWS` (1648 = 1728 - 0x2c - 0x24) with
  `InjectRefused::TooLong`, counted in `inject_refused_size`. `MAX_INJECT_FRAME` (1684) still applies to the Linux profile.
  `inject_pad_dropped` remains for a pad above the minimum.
- Test model (`windows_datapath.rs`): P5 is the only mode and the model carries V0 to V6. The PPI clause is corrected
  (`PPIOffset >= 0x24`, `PPILength <= 0x21c`, both inside `L`, `PPIOffset + PPILength <= DataOffset`), one failing case per
  clause; the old datapath note's "PPIOffset below 0x21d" is the error D3 named. `RECV_BUF_COMPLETE` (R6) and
  `SEND_BUF_COMPLETE` (R7) are asserted against the doc's checks.
- storvsc: every completion the responder and `disk.rs` build keeps byte 23 bit 0 clear (bytes 17 to 19 zero), has `srb_status`
  in `{0x01, 0x20, 0x84}` (never `0x08`) and `sense_info_length` 0 unless `scsi_status` is 2 (then 18). New counter
  `StorvscStats::unexpected_address` (path_id >= 8, target_id >= 2 or lun 0xFF), informational and outside `replies()` and
  `dropped()`; `StorvscStats::unexpected_address_block()` returns its own delimited report block only when non-zero. It is not
  wired into the run report yet.
- Mutation checks (applied, seen failing, reverted): dropping the `max(.., P5_MIN_TRAILING_PAD)` clamp fails six
  `windows_datapath` tests; setting completion byte 23 to 1 fails the new invariant test and fifteen existing storvsc tests.
