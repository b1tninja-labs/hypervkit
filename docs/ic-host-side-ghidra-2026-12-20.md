# Integration components, host side: re-verification against the named host binaries (2026-12-20)

Scope: our host-side IC responders (`crates/hvworker-hv/src/ic`, `IcProfile::WindowsShaped`, and the wiring in
`crates/hvworker-vm/src/services.rs`) compared with what the **named** host implementation does: `vmiccore.dll`
(heartbeat, shutdown, time sync, guest interface, the `ICEndpoint` framing layer), `vmicvdev.dll` (KVP, VSS),
`vmicrdv.dll` (RDV), `vmbuspiper.dll` (pipe layer). PDB names were applied on 2026-12-20
(`docs/ghidra-symbols-2026-12-20.md`); every function below is a PDB public name, with its address in the Ghidra project
`hyperv` (image base `0x180000000`).

Method and limits. Read-only: decompile, memory reads and function-name searches through the Ghidra MCP; nothing was
renamed, saved, imported or re-analysed, no original binary was touched, nothing was run, no VM or service was touched.
No decompiler output is kept here, only short conditions. `vmwp.exe` (the worker process that hosts these DLLs) was not
read in this pass: everything below is the per-device layer, which is where the framing, versions, order and timers
live. Confidence words: **decompiled** = read in the named function; **inferred** = follows from decompiled code but a
field or argument was not visible in the decompile; **not found** = searched, absent. The host DLLs are one Windows build;
the guest side is `docs/ghidra-icsvc-findings.md` (unchanged by this note).

## 1. Function map

| Role | Function (PDB name) | Image | Address |
|---|---|---|---|
| Header validate (EverParse) | `EpIcMsgValidateIcMsgHdr` | vmiccore | `0x18002ee50` |
| Negotiate payload validate / check | `EpIcMsgValidateIcMsgNegotiate`, `EpIcMsgCheckIcMsgNegotiate` | vmiccore | `0x18002f360`, `0x18002edc4` |
| Version field validate | `ValidateIcVersion` | vmiccore | `0x18002f6ec` |
| Receive path | `ICEndpoint::DispatchBuffer` | vmiccore | `0x180028350` |
| Receive thread (reads up to `0x3400`) | `ICEndpoint::DispatchThreadFunc` | vmiccore | `0x1800286a0` |
| Open: reset versions, start thread | `ICEndpoint::Connect` | vmiccore | `0x1800280fc` |
| Negotiation request | `ICEndpoint::InitVersionNegotiation` | vmiccore | `0x1800287ec` |
| Generic request/reply | `ICEndpoint::MsgTransactRequest` | vmiccore | `0x180028dac` |
| Header builder | `ICMsgPack` | vmiccore | `0x180029a24` |
| Transaction table (id alloc, completion) | `ICMsgTransactionTbl::Add`, `::Complete` | vmiccore | `0x180029b5c`, `0x180029d48` |
| Version pick | `ICVersionSelect` | vmiccore | `0x180029948` |
| Channel open sequence | `ICParent::ConnectSafe` | vmiccore | `0x18002cfcc` |
| Offer channel / feature to GUID | `ICTransportVMBusServer::OfferChannel`, `ICFeatureTransportGen` | vmiccore | `0x18002d520`, `0x180027a70` |
| Heartbeat | `ICHeartbeatParent::Run`, ctor `0x180021548` | vmiccore | `0x180021c70` |
| Time sync | `ICTimeSyncParent::Run`, `SendSync`, `SendProbe`, `SendSample`, `SendReferenceSample` | vmiccore | `0x180026760`, `0x18002706c`, `0x1800269f0`, `0x180026e80`, `0x180026c90` |
| Shutdown | `ICShutdownVdevDevice::Shutdown`, `ICShutdownParent::Execute` | vmiccore | `0x180024a60`, `0x180025118` |
| Guest interface | `ICGuestInterfaceParent::StartCopyFileToGuest`, `SendFileData`, `SendInformationalMessage` | vmiccore | `0x18001d3e8`, `0x18001d2a8`, `0x18001d37c` |
| KVP | `ICKvpExchangeParent::Run`, `Set`, `Delete`, `EnumerateUsingChild`, ctor | vmicvdev | `0x18001b830`, `0x18001bbd4`, `0x18001a36c`, `0x18001a5f8`, `0x180019ac4` |
| VSS | `ICVssParent::SendRqst*`, `ICVssVdevDevice::Initialize` | vmicvdev | `0x18001ee64` to `0x18001f5a0`, `0x18001e3d0` |
| RDV | `ICRdvParent::Initialize`, `ICRdvVdevDevice::Initialize`, `LoadRdvVmTransportDll` | vmicrdv | `0x1800124f0`, `0x18000f510`, `0x18000f7b0` |

## 2. Framing and the endpoint layer (all components)

| Item | Our behaviour | Host behaviour (decompiled) | Match? |
|---|---|---|---|
| IC header | 0x14 bytes: frame u16.u16, type u16, message u16.u16, payload size u16, status u32, txn u8, flags u8, reserved u16 | Same layout (`ICMsgPack`, `EpIcMsgValidateIcMsgHdr`): frame `+0`, type `+4`, message `+6`, size `+0xa`, status `+0xc`, txn `+0x10`, flags `+0x11`, reserved `+0x12`, payload `+0x14` | yes |
| Request flags | 3 | `ICMsgPack` writes 3; status 0 | yes |
| Reply recognition | `flags & 5 == 5` | `DispatchBuffer`: `(flags & 5) == 5` is a reply | yes |
| Accepted flags range | any byte | the validator accepts a flags byte of 1 to 5 only (`flags - 1 < 5`); 0 and 6 and above are a malformed header | **differs** (we are lenient) |
| Message type range | any u16 | the validator accepts types 0 to 8 only (`type <= 8`) | **differs** (lenient) |
| Payload size | `1..=0x33ec`, packet `<= 0x3400`, empty refused on write | request body must be non-empty and `<= 0x33ec` (`MsgTransactRequest`); reads are `0x3400` (`DispatchThreadFunc`); a read of 0 or with `size - 0x14 > 0x33ec` is dropped | yes |
| Size consistency | `payload_size + 0x14 == packet length` exactly | EverParse checks the declared size fits; `DispatchBuffer` then **loops**, so one read may hold several IC messages back to back and each is dispatched in turn | **differs** (we reject trailing bytes) |
| Reply header versions on negotiate | n/a for replies; we send the request with 0.0 / 0.0 under `WindowsShaped` | request: both versions are `_IC_VERSION_NULL` (zero) for type 0 (`MsgTransactRequest` passes null versions when the first argument is 0). On receive, a type-0 message must carry all-zero frame and message versions, else "Invalid message header for version negotiation" is logged and the message dropped | yes for requests under WindowsShaped; **Linux profile differs** (sends frame 1.0) |
| Versions on non-negotiate | request carries the negotiated pair | requests carry the negotiated pair (`+0x108` frame, `+0x10c` message); if either is still zero the call fails `0x10df` and nothing is sent. On receive a non-negotiate message must carry **non-zero** versions equal to the negotiated pair (the decompile compares the low u16 of each, i.e. the major; minor comparison not seen, verify in disassembly), else "incorrect version" and dropped | **differs**: `parse_packet` accepts all-zero versions on non-negotiate messages |
| Transaction ids | `alloc_txn` from 0, skipping ids pending | one counter per endpoint, atomically incremented, id = low byte of (counter + 1), so the **first id is 1**; pending requests are a map keyed by id with an event whose status starts at `0x800703e5`; a reply is routed by id (`Complete`) | minor (start value) |
| Reply to a request that expects no payload | reply payload may be anything | when the caller supplied no response buffer the reply payload is dropped; when one was supplied and the reply payload is larger than it the transaction status becomes `0x8007006f` | **differs** for any reply larger than the host buffer (see heartbeat) |
| Reply status handling | status 0 accept, else refuse | `MsgTransactRequest`: status 0 is success; a negative status is returned as the HRESULT; a **non-zero non-negative** status is "Invalid transaction status code" and mapped to `0x80004005` | partial (engine treats any non-zero as refusal, which is the same net result) |
| Guest-initiated request | `unexpected_requests` counter, dropped | looked up in a handler table at endpoint `+0x40` indexed by message type; an empty slot logs "No registered message handler" and the message is dropped. Nothing in the 12 `ICEndpoint` members populates the table and no registration function was found by name; **not found** who fills it | yes (drop) |
| Frame versions offered | 1.0 and 3.0 | `gm_SupportedFrameworkVersions` at `0x18003a230` (vmiccore) and `0x180034bc0` (vmicvdev) = 1.0, 3.0 | yes |
| Negotiation reply validation | `negotiate::parse` accepts 1 to 64 per list | `EpIcMsgValidateIcMsgNegotiate`: frame count at most 1 and message count at most 1, four reserved bytes present; the host then runs `ICVersionSelect` of **its own** list against the guest's single entry per list and fails "negotiation reply contains no/unsupported version" if nothing matches | **differs** (lenient; counts above 1 are a protocol error on the host) |
| Version choice | `pick`: last of ours also offered | `ICVersionSelect`: scans our list in order, the last entry the peer also lists wins; also reports whether the choice is the last entry of our list ("highest") | yes |
| Pipe header (8 bytes: flags 1, size) | transport writes and reads it | not in these DLLs (kernel pipe driver reached through `vmbuspiper.dll`: `NtOpenFile` + `DeviceIoControl 0x3ec03c`/`0x3ec058`); the IC layer reads and writes bare IC messages | consistent with `docs/vmbus-observed.md` |
| Negotiation timeout and retry | `NEGOTIATE_DELAY` 300 ms after open, no retry timer in the codec | sent **immediately** after the pipe connects, 60 000 ms timeout; on timeout (`GetLastError() == 0x102`) `ConnectSafe` sends it again; any other failure disconnects and the Run loop reconnects | **differs** (see change list) |
| Versions after reconnect | n/a | `Connect` zeroes both negotiated versions every time; the channel must renegotiate | note for the engine (`set_negotiated` replaces; fine) |

### 2.1 Channel type GUIDs and offer (cross-check of the constants)

`ICFeatureTransportGen` (`0x180027a70`, identical in vmicvdev at `0x18001f7b8`) takes a feature index `0..8` and picks
a 16-byte type GUID from the table at `0x1800543f0` and a 16-byte default **instance** GUID from the table at
`0x180054360` (vmiccore; same two tables in vmicvdev at `0x18004aee0` and `0x18004ae50`). The feature index of each
parent object is stored in its constructor, which settles the naming left open in `guest-service-re.md` H4:

| Index | Constructor stores | Type GUID (table `0x1800543f0`) | Default instance GUID (table `0x180054360`) | In our code |
|---|---|---|---|---|
| 1 heartbeat | `ICHeartbeatParent` | `57164f39-9115-4e78-ab55-382f3bd5422d` | `fd149e91-82e0-4a7d-afa6-2a4166cbd7c0` | `HEARTBEAT_CLASS` matches |
| 2 KVP | `ICKvpExchangeParent` (`0x180019ac4`) | `a9a0f4e7-5a45-4d96-b827-8a841e8c03e6` | `242ff919-07db-4180-9c2e-b86cb68c8c55` | `KVP_CLASS` matches |
| 3 shutdown | `ICShutdownVdevDevice::Initialize` (`0x180024430`) | `0e0b6031-5213-4934-818b-38d90ced39db` | `b6650ff7-33bc-4840-8048-e0676786f393` | `SHUTDOWN_CLASS` matches; the other candidate in the old note is the instance id |
| 4 time sync | `ICTimeSyncParent` ctor (`0x180026114`) | `9527e630-d0ae-497b-adce-e80ab0175caf` | `2dd1ce17-079e-403c-b352-a1921ee207ee` | `TIMESYNC_CLASS` matches |
| 5 VSS | `ICVssVdevDevice::Initialize` (`0x18001e3d0`) | `35fa2e29-ea23-4236-96ae-3a6ebacba440` | `2450ee40-33bf-4fbd-892e-9fb06e9214cf` | not offered |
| 6 RDV | `ICRdvVdevDevice::Initialize` (`0x18000f510`) | `276aacf4-ac15-426c-98dd-7521ad3f01fe` | `f5bee29c-1741-4aad-a4c2-8fdedb46dcc2` (`g_ICInstanceGuidRdv`, confirmed in vmicrdv) | not offered |
| 7 guest interface | `ICGuestInterfaceVdevDevice::Initialize` (`0x180017c60`) | `34d14be3-dee4-41c8-9ae7-6b174977c192` | `eb765408-105f-49b6-b4aa-c123b64d17d4` | not offered |
| 0 and 8 | not constructed in the three IC DLLs read | `9722c3e7-8f86-456d-8b6c-6009da4ccd0b` (0) | `77b80a1a-c226-427b-b65b-dba0df85c812` (0) | n/a |

All four GUIDs we offer are the type GUIDs of the matching feature (decompiled index use, not a remembered value).
Whether our instance GUIDs equal the table-A defaults was not checked (grep the offer code in `hvworker-vm`); guests
bind by type, so a mismatch is cosmetic, but using the table-A values would make the offer indistinguishable.
`OfferChannel` builds a `0xb0` struct with the pipe flag word `0x20110000` (`0x21110000` when no explicit GUID); the
flag meaning is still not decoded.

## 3. Message version lists the host offers

| IC | Host list (decompiled data) | Where | Our `services.rs` / codec offer | Match? |
|---|---|---|---|---|
| Heartbeat | **3.0, 3.1** (count 2) | `0x18004c178`, set in `ICHeartbeatParent` ctor `0x180021548` | `[(3,0),(4,0)]` | **differs**: we offer 4.0 (the host never does) and omit 3.1 |
| Time sync | **1.0, 3.0, 4.0** (count 3) | `0x18004c190`, ctor `0x180026114` | Linux `[(3,0),(4,0)]`; Windows `[(4,0)]` (`WINDOWS_OFFERED_MESSAGE_VERSIONS`) | **differs** (the host also offers 1.0); a guest listing only 4.0 still matches |
| Shutdown | **1.0, 3.0, 3.1, 3.2** (count 4) | `0x18004c180`, `ICShutdownVdevDevice::Initialize` | `(1,0),(3,0),(3,1),(3,2)` | yes |
| KVP | **3.0, 4.0, 5.0** (count 3) | `0x180042bf0` (vmicvdev), `ICKvpExchangeParent` ctor | `(3,0),(4,0),(5,0)` | yes |
| VSS | config word `0x100`: **5.0, 4.0** (count 2, in that order); otherwise **5.0, 6.0, 7.0** (count 3) | `0x180042c00` / `0x180042c08`, `ICVssVdevDevice::Initialize` | none | n/a. Note the order in the first list: with the "last match wins" rule it selects 4.0 when the guest offers both |
| Guest interface | **1.1** (count 1) | `0x18004c170` | none | n/a |
| RDV | **1.0, 3.0** (count 2) | `0x18002e370` (vmicrdv) | none | n/a |

The negotiation request is built by `InitVersionNegotiation`: payload u16 frame count (always 2), u16 message count,
four zero bytes, the frame list, then the message list. Our `negotiate::build` writes the same layout.

## 4. Per-IC comparison

### 4.1 Heartbeat (type 1)

| Aspect | Our behaviour | Host behaviour | Match? |
|---|---|---|---|
| Payload | WindowsShaped 16 bytes (u64 seq, u32 state, 4 reserved); Linux 40 | exactly 16 bytes: first u64 = counter, rest zero (`ICHeartbeatParent::Run`: request length `0x10`, reply buffer `0x10`) | yes (Windows); Linux 40 is **wrong for the host** |
| Reply size | accepts >= 16 | reply buffer is 16 bytes: a reply payload **larger than 16** completes with `0x8007006f` and is a failed transaction | **differs**: `is_valid_reply_for` accepts a longer reply |
| Sequence | starts at 1, steps by 2 | counter starts at 0 and is advanced by **2 before each send**: 2, 4, 6, ... | **differs** (start 2) |
| Reply check | reply seq `== request + 1` | first qword of the reply must equal request + 1, else the iteration fails `0x8007000d` (out of order); state field at reply `+8` is mapped 0,1,2 to host states 1,2,3, anything else to 1 | yes for seq; we do not read the state |
| Interval | 2 000 ms | `+0x98` = 2 000 ms between requests (`WaitForInterval`) | yes |
| Per-request timeout | the next tick (2 s) counts as a miss | timeout = base 1 000 ms shifted left by a back-off counter that grows 0 to threshold-1 on failures and shrinks on success, so 1, 2, 4, 8, 16 s | **differs** |
| Failure threshold | 5 misses then `Unresponsive` | threshold 5 (`+0x94`); at the limit the state becomes 4 when the last error was a timeout (`0x800705b4`) or out-of-order (`0x8007000d`) while connected, else 5; first request is sent immediately after negotiation | yes (count); different reaction |
| Reaction to a bad reply | counts a miss, keeps the channel | a timeout or out-of-order does **not** disconnect; any other failure (bad status, oversized reply, header error) disconnects the endpoint and reconnects, which renegotiates | **differs** |
| Order at open | negotiate, then first heartbeat on the next tick | negotiate (60 s timeout), then at once `HeartbeatConnected` and the first request; the next after 2 s | close |

### 4.2 Time sync (type 4)

| Aspect | Our behaviour | Host behaviour | Match? |
|---|---|---|---|
| Message version 4.0 payload | WindowsShaped 24 bytes: u64 parent time, u64 reference time, flags, leap, stratum, 3 reserved | `SendReferenceSample`: u64 at `+0` = precise UTC FILETIME, u64 at `+8` = VM reference time from `IVmTimeSource`, `+0x10` flags, `+0x11` leap (from `W32TimeQueryStatus`), `+0x12` stratum; reply buffer `0x18`. The request length argument is not visible in the decompile (inferred 0x18) | yes (inferred) |
| Linux profile 4.0 | 22 bytes | the host sends 24 bytes (inferred) | **differs** (a Linux guest reading a struct of 22 still works) |
| Message versions < 4.0 (1.0, 3.0) | 22-byte sample | `SendSync`/`SendSample`/`SendProbe`: payload length `0x1c`, u64 at `+0`, u64 at `+8` (sample: child clock from the probe), flags byte at `+0x18`: 1 sync, 2 sample, 0 probe; reply buffer `0x1c` | **differs** (we have no 28-byte form) |
| Flags | SAMPLE (2) by default; SYNC (1) only when `allow_clock_step` | version 4.0: **flags 1 (sync) at every connect**, then flags 2 every 5 s; `(flags & 2)` adds W32Time leap/stratum. Version < 4.0: sync at connect and on resume, probe + sample every 5 s | **differs** (host always syncs once at connect; ours is opt-in) |
| Cadence | 30 000 ms | **5 000 ms** wait on the pause/resume event (`WaitForEvent ... 5000`), a sample on each timeout | **differs** |
| On resume | n/a | version 4.0: disconnect and reconnect (renegotiate, flags 1 again); version < 4.0: `SendSync` | not modelled |
| Timeouts | `kvp_reply_timeout` n/a; no timer for samples | transaction timeout 60 000 ms; a timeout (`0x800705b4`) is tolerated; any other failed HRESULT is **thrown** (the host device fails) | engine is lenient |
| Header versions | negotiated pair | negotiated pair | yes |

### 4.3 Shutdown (type 3)

| Aspect | Our behaviour | Host behaviour | Match? |
|---|---|---|---|
| Payload | `0x80c`: reason u32, timeout u32, flags u32, message 2048 bytes | `0x80c`; `ICShutdownParent::Execute` zeroes it, **reason = `0x80000000`, timeout = 0** (constants), flags at `+8`, message copied as UTF-16 from `+0xc`, at most `0x400` units including the NUL; longer fails `0x8007007a` | layout yes; **reason/timeout are constants in the host**, ours are free fields |
| Flags | bit 0 force, bit 1 restart, bit 2 hibernate | `Shutdown(force, restart, msg)` builds `(force != 0) \| (restart ? 2 : 0)`; hibernate is a separate method that sets 4 | yes |
| Version gating | none | flag 4 (hibernate) is refused with `0x80070032` unless the negotiated message version is **3.2 or higher**; flag 2 (restart) refused with `0x80070032` unless **3.1 or higher** (checked from `GetNegotiatedMessageVersion`) | **differs**: we do not gate on the negotiated version |
| Encoding | WindowsShaped UTF-16LE | UTF-16 | yes |
| Header versions | negotiated pair required | negotiated pair | yes |
| Timeout | 60 000 ms | `MsgTransactRequest(..., 60000)` | yes |
| Reply | header only, status 0 accepts | no response buffer; reply payload ignored; status 0 success, negative HRESULT passed through, other non-zero becomes `0x80004005` | yes |

### 4.4 KVP exchange (type 2)

| Aspect | Our behaviour | Host behaviour | Match? |
|---|---|---|---|
| Payload | `0xa14`; op byte, pool byte, set: type `+4`, key size `+8`, value size `+0xc`, key `+0x10` (512), value `+0x210` (2048) | identical for set (`ICKvpExchangeParent::Set`: op 1, pool, `+4` type, `+8` key size, `+0xc` value size, key `+0x10`, value `+0x210`, total `0xa14`) | yes |
| Operations | set 1, delete 2, enumerate 3 | set 1, delete 2 (key size at `+4`, key at `+8`), enumerate 3 (index at `+4`) | yes |
| Pools | set/delete in 0 and 3 only; enumerate 0 to 3 | set and delete accept pools 0 and 3 only; enumerate pools 0 to 3 (4 and above `0x80070057`) | yes |
| Key / value limits | key 4 to 0x200 bytes; value `<= 0x800`, types 1, 2, 4, 11 | key size 4 to `0x200` and `ICKvpExchangeVerifySimpleString`; value `ICKvpExchangeVerifyValue` (`0x180027100`) | yes (as recorded earlier) |
| Enumerate reply | index, type `+8`, key size `+0xc`, value size `+0x10`, key `+0x14`, value `+0x214` | the same offsets; key size must be 4 to `0x200`, key and value re-validated, a bad reply returns `0x8007000d`; status `0x80070103` ends the list | yes |
| Timeouts | enumerate 5 000 ms (`kvp_reply_timeout_ms`), set and delete the same | enumerate **750 ms** (`0x2ee`), set and delete **2 000 ms** | **differs** (enumerate; ours is longer, harmless) |
| Message versions | 3.0, 4.0, 5.0 | 3.0, 4.0, 5.0 | yes |
| Order at open | negotiate, then our harvest on the first tick, repeated every 60 s | after negotiate: `StageValueSend` for pool 0 then pool 3 (the host's items pushed to the guest, via set), `SendStagedGuestIpInformation`, one telemetry trace; then it waits for the pause/resume event or the endpoint dying; on resume it resends pool 0. **No periodic enumerate**: enumerate is on demand from the management API | **differs** (we harvest on a timer and never push the host pools) |
| Guest-initiated KVP | dropped | dropped (no handler registered that we could find) | yes |

### 4.5 VSS (type 5): not implemented by us

Host facts for a later implementation (all `ICVssParent`, vmicvdev):

| Operation (byte 0 of the payload) | Function | Min message version | Request size | Response | Timeout |
|---|---|---|---|---|---|
| 2 check hot backup | `SendRqstCheckHotBackupSupport` | 5.0 (`0x80070032` below) | `0x20` | `0x20`, u32 at `+8` must be below 7 else `0x80004005` | 60 s |
| 3 get direct-mapped devices info | `SendRqstGetDirectMappedDevicesInfo` | none checked | `0x20`, u32 in `+8` | `0x20`, u32 at `+8` | 60 s |
| 4 backup complete | `SendRqstBackupComplete` | 4.0 (below that it silently succeeds without sending) | `0x20`, u32 at `+8` | `0x20` | infinite |
| 5 freeze applications | `SendRqstFreezeApplications` | 5.0 | `0x1874`: u32 at `+8`, u32 at `+0xc`, LUN count at `+0x10`, 0x18-byte LUN entries from `+0x14` | none | **1 200 s** |
| 6 thaw applications | `SendRqstThawApplications` | 5.0 | `0x20` | `0x20` | 60 s |
| 7 auto recover | `SendRqstAutoRecover` | 5.0 | 5.0: `0x1874`; 6.0 and higher: `0x30d4`, LUN count at `+0x10`, entries from `+0x14` (6.0 and up also a second array at `+0x1874`) | none | 600 s |
| 8 query guest cluster information | `SendRqstQueryGuestClusterInformation` | 6.0 (6.0 request `0x1c90`, 7.0 `0x1c98`) | as left | `0x1c90`/`0x1c98` buffer | 60 s |

Frame 1.0/3.0; message versions in section 3. The host never sends op 0 or 1 in these functions.

### 4.6 Guest interface (type 7), file copy

| Aspect | Our behaviour | Host behaviour | Match? |
|---|---|---|---|
| Messages | `guest_service` builders (codec only; no channel in the engine) | start copy op 0, `0x440`; write chunk op 1, `0x1838` (chunk at most `0x1800`, else `0x8007007a`); ops 2 and 3, `0x24`, reached through `SendInformationalMessage` | layout yes |
| Start-copy fields | job `+0x14`, path 1 `+0x24`, path 2 `+0x22c` (260 units each), flags `+0x434`, u64 `+0x438` | the same; bit 0 and bit 1 of the flags come from the two integer arguments; each path copied up to 259 units, longer fails `0x800700a1` | yes |
| Write fields | job `+0x14`, offset `+0x28`, length `+0x30`, data `+0x34` | the same | yes |
| Bytes `+4..+0x14` | zero | zero (`GUID_NULL`) | yes |
| Timeout | none | 60 000 ms; no response buffer, reply payload ignored | n/a |
| Version | none | offered 1.1 only | n/a |

### 4.7 RDV

`vmicrdv.dll` registers a feature-6 IC with message versions 1.0 and 3.0 and a `0x804`-byte buffer, but the device
does not speak IC messages itself: `ICRdvVdevDevice::LoadRdvVmTransportDll` loads `vmrdvcore.dll`
(`VmRdvCore_CreateInstance`, `GetInstance`, `TerminateInstance`) and creates an `RdvVDevServerRpc` instance bound to
the VM id and the RDV instance GUID. The payload protocol therefore lives in `vmrdvcore.dll` / `rdvvmtransport.dll`
(see `docs/ghidra-vmrdvcore-findings.md`). We implement nothing for RDV; no match to make.

## 5. What the engine does differently, ranked

1. **Heartbeat shape the host actually uses**: 16-byte request, reply must be 16 bytes or less, sequence 2, 4, 6; a longer
   reply is a failed transaction on the host. Our `is_valid_reply_for(WindowsShaped)` accepts longer.
2. **Time sync cadence and flags**: the host sends flags 1 once at connect and flags 2 every 5 s, not 30 s, and there is
   a 28-byte form for message versions below 4.0 that we cannot produce.
3. **Version gating in shutdown**: restart needs 3.1, hibernate needs 3.2 (`0x80070032` otherwise); reason is the constant
   `0x80000000`, timeout 0.
4. **Receive-side strictness**: the host rejects a non-negotiate message with zero versions, flags outside 1..5, types above
   8, and a negotiation reply with more than one version per list; and it accepts several IC messages in one read.
5. **Open order**: KVP pushes pools 0 and 3 right after negotiation instead of harvesting; negotiation is immediate with a
   60 s timeout and an automatic retry on timeout.
6. **Heartbeat timers**: per-request timeout with back-off (1 s doubling to 16 s), no disconnect on timeout or
   out-of-order, disconnect and renegotiate on any other failure.
7. **Offer lists**: heartbeat 3.0/3.1 (not 4.0), time sync with 1.0.
8. Transaction ids start at 1; enumerate timeout 750 ms.

## 6. Change list for a later agent (no code was edited here)

Each item names the file, the change and a test idea. Keep `LinuxObserved` byte-for-byte unless an item says otherwise.

1. `crates/hvworker-hv/src/ic/heartbeat.rs`
   - `next_seq(WindowsShaped, None)` returns 2 (first value of a counter that adds 2 before sending); later values add 2.
     Keep the zero guard for wraparound. Tests: sequence 2, 4, 6; the guest-side rule from `ghidra-icsvc-findings.md`
     section 4 still accepts it (first request `2`, then previous reply plus one).
   - `is_valid_reply_for(WindowsShaped, ..)`: reject a reply payload longer than 16 bytes (the host buffer is 16). Test:
     a 40-byte reply with correct seq is refused under `WindowsShaped`, accepted under `LinuxObserved`.
   - Optionally expose `reply_state(payload) -> u32` mapping 0, 1, 2 to 1, 2, 3 and anything else to 1.
2. `crates/hvworker-hv/src/ic/engine.rs`
   - Heartbeat per-request timeout with back-off: base 1 000 ms << n, n grows on failure up to `miss_limit - 1`, shrinks by
     one on a success after a clean cycle; a miss is a timeout, not "next tick". Keep `heartbeat_interval_ms` 2 000.
     Tests: five consecutive timeouts at 1, 2, 4, 8, 16 s declare `Unresponsive`; one valid reply resets.
   - Add `Event::Disconnect(Service)` (or a flag on `GuestState`) for "bad status or oversized reply": the host
     disconnects and renegotiates; do not disconnect on timeout or wrong sequence. Wire to `hvworker-vm` so the channel
     returns to the negotiation stage.
   - Time sync default `timesync_interval_ms` 5 000; the first sample after negotiation carries `FLAG_SYNC` (as the host
     does) when a new config field `first_sample_syncs` is set, default off to keep `allow_clock_step` semantic: the
     ordinary samples stay `FLAG_SAMPLE`. Tests: first tick flags 1 with the field set, then flags 2 every 5 000 ms.
   - KVP: replace the timer harvest by "push pool 0 then pool 3 after negotiation" plus on-demand enumerate (keep the
     harvest as an explicit API); `kvp_reply_timeout_ms` per operation: enumerate 750, set and delete 2 000.
   - First transaction id 1 (initialise `next_txn` to 1).
3. `crates/hvworker-hv/src/ic/timesync.rs`
   - Add the 28-byte (`0x1c`) sample for message versions below 4.0: u64 parent time `+0`, u64 child/probe time `+8`,
     u64 round trip `+0x10`, flags byte `+0x18`, padding to 28 (host reply buffer `0x1c`). Select by negotiated
     version (below 4.0 uses it, 4.0 uses the 24-byte form). Under `LinuxObserved` the 22-byte sample stays (a Linux guest
     was seen to accept it); consider switching to 24 bytes only after a Linux run.
   - `WINDOWS_OFFERED_MESSAGE_VERSIONS` and the Linux list: the host offers `1.0, 3.0, 4.0`; make a
     `HOST_OFFERED_MESSAGE_VERSIONS` constant with exactly that and use it in `services.rs` for the host-driven
     negotiation (keep the guest-side Windows list for guest-shaped tests).
4. `crates/hvworker-hv/src/ic/shutdown.rs`
   - `to_packet_for` takes the negotiated message version: refuse (`IcError::Invalid`, or a new
     `IcError::Unsupported`) flag 2 below 3.1 and flag 4 below 3.2, mirroring the host's `0x80070032`.
   - `ShutdownRequest::host_default(message, flags)` with `reason_code = 0x8000_0000`, `timeout_seconds = 0`. Message
     limit 1023 units plus NUL (already enforced).
   - Reply: treat a non-zero non-negative status as `0x80004005` (`Refused(0x80004005)`), not as the raw value.
5. `crates/hvworker-hv/src/ic/mod.rs`
   - `parse_packet`: add a strict mode (used under `WindowsShaped`) that rejects flags outside 1..=5, message type above
     8, and, when `negotiated` is `Some`, a non-negotiate message whose versions are zero. Add
     `split_packets(buf) -> impl Iterator<Item = &[u8]>` for several IC messages in one read, and use it in the engine's
     input path. Tests: zero-version heartbeat reply rejected strictly, accepted leniently; two concatenated replies are
     both delivered.
   - `negotiate::parse_reply` strict variant: counts must be 0 or 1 each; a count above 1 is `Invalid`.
6. `crates/hvworker-hv/src/ic/negotiate.rs` and `crates/hvworker-vm/src/services.rs`
   - Heartbeat offer: `3.0, 3.1` instead of `[(3,0),(4,0)]` for `WindowsShaped` (host list); check that the Linux guest
     still negotiates 3.0 (it should).
   - Negotiation at open: send immediately when the guest has opened the ring (drop the fixed 300 ms in the
     Windows-shaped path, keep it for Linux), and if no valid reply arrives within 60 s send it again (no counter
     bump needed beyond the transaction id).
   - Instance GUIDs for the four offers: use the table-A values in section 2.1.
7. New (optional, only when VSS or the guest interface is wanted): `crates/hvworker-hv/src/ic/vss.rs` with the table in
   section 4.5 (`VssOperation`, size constants `0x20`, `0x1874`, `0x30d4`, `0x1c90`, `0x1c98`, version gates, check-hot-backup
   reply `< 7`), versions `5.0/4.0` or `5.0/6.0/7.0`, frame `1.0/3.0`; and an engine `Service::Vss` with the 1 200 s freeze timeout.
   `guest_service.rs` already matches the host's layouts; add version 1.1 to its negotiation offer and a 60 s timeout.
8. Docs: after the changes, update `docs/windows-guest-services-plan.md` R3 (the "timings are the host's choice" note now
   has host values) and `docs/ghidra-icsvc-findings.md` section 4 (the guest accepts the host's 2, 4, 6).

Test ideas that need no guest: golden bytes for each host message built by hand from the offsets above (negotiate request
for each IC with its version list, heartbeat seq 2, shutdown with reason `0x80000000`, time-sync 24 and 28 byte samples, KVP
set/delete/enumerate), plus a fuzz round that feeds `parse_packet` strict mode random flags, types and version words.
A real run against a Windows guest remains the only proof for any "inferred" row (time-sync payload sizes, the
major-only version comparison in `DispatchBuffer`).

## 7. Not done, and open items

- `vmwp.exe` was not read; who populates the endpoint handler table at `+0x40`, how `vmwp` pairs a device with a VM
  and what it does with the heartbeat states 4 and 5 are not covered.
- The `DispatchBuffer` version compare reads as a 16-bit compare of the major only; confirm in disassembly before
  relying on "minor is not checked".
- Time-sync request length arguments are lost in the decompile of `SendReferenceSample` and `SendSync`; the sizes in 4.2
  come from the response buffer values (`0x18`, `0x1c`) and the field offsets written.
- VSS: the `0x100` config word that selects the 5.0/4.0 list is not decoded; the byte-0 operation numbers are from the
  request builders, the names of operations 0 and 1 are not seen.
- KVP: behaviour when the negotiated version is 5.0 or higher (`EnumerateUsingHypervisor`, pool 2) not decoded.
- Nothing was refused; one shell call failed once on a transient classifier error and was not retried.

## 8. Implemented (2026-12-20)

Section 6 items 1 to 6 are implemented offline, all under `IcProfile::WindowsShaped`; items 7 (VSS, guest interface) and 8
(plan documents) are not. **Every behaviour is from decompile of the host binaries; no Windows guest has run**, and the rows
this note marks "inferred" stay so. `LinuxObserved` bytes did not change (`linux_golden*.rs` untouched and passing).

What is on by default and what is opt-in. The codec changes of items 1 are on for the Windows profile and the existing tests
that pinned the old values were changed with them: `heartbeat::next_seq(WindowsShaped, None)` is 2 and steps by 2 (zero
restarts at 2), and `is_valid_reply_for(WindowsShaped, ..)` refuses a reply longer than 16 bytes. The Windows offers are now
the host's lists: heartbeat 3.0 and 3.1, time sync 1.0, 3.0 and 4.0 (`HOST_OFFERED_MESSAGE_VERSIONS`; the guest-shaped
`WINDOWS_OFFERED_MESSAGE_VERSIONS` stays). Everything in the engine is behind `engine::HostPolicy`, a field of
`EngineConfig` that is `HostPolicy::OFF` by default and ignored unless the profile is Windows-shaped (`HostPolicy::HOST`
turns all on; `EngineConfig::windows_host()` is that plus the host cadences 2 s, 5 and 5 s). This is a deviation from the
note, which asked for some of these as new defaults: the existing engine, monitor and `windows_guest_model` tests pin the
miss-at-next-tick heartbeat, the timer harvest and the 30 s sample cadence, and a default change would have moved a
`VmConfig::ic_engine_config` run without anyone asking for it. Nothing sets the policy from the command line.

| Item | Where | Switch | Tests |
|---|---|---|---|
| Heartbeat sequence 2, 4, 6; reply over 16 bytes refused; `reply_state`; `timeout_ms(level)` 1 to 16 s as a policy value; host constants | `ic/heartbeat.rs` | none (Windows profile) | `host_shaped.rs`, `hardening_windows.rs` (two rows changed), `engine/tests.rs` (first sequence 2) |
| Heartbeat per-request timeout with back-off, sequential requests, `Event::HeartbeatTimeout`, `Event::Disconnect` (bad status, reply over 16 bytes, reply too short, unparseable packet while a request waits; a timeout or a wrong sequence does not disconnect), first request at once after a renegotiation | `ic/engine.rs`; `services.rs` (`EngineHost` handles the event, `IcChannel::renegotiate`) | `heartbeat_backoff` | five timeouts at 1, 2, 4, 8, 16 s give `Unresponsive` at 32 s and one reply recovers; the disconnect rows; a host test that drives the channel back to the negotiation request |
| Time sync: `HOST_INTERVAL_MS` 5 000 (preset), first sample `FLAG_SYNC` (a sample skipped for the clock does not spend it; a renegotiation re-arms it), 28-byte sample below message 4.0 (`to_payload_below4`, `from_payload_below4`, `to_packet_host`), offered list 1.0, 3.0, 4.0 | `ic/timesync.rs`, `ic/engine.rs` | `timesync_first_sample_syncs`, `timesync_below4_samples` | golden bytes of the 28-byte form, 24 versus 28 by negotiated version, echo size check |
| Shutdown: `host_default` (reason `0x80000000`, timeout 0), `version_gate_status` (restart below 3.1, hibernate below 3.2 give `0x80070032`; `IcError::Unsupported`, nothing is sent), `host_reply_status` (a non-zero non-negative status reads as `0x80004005`) | `ic/shutdown.rs`, `ic/engine.rs` | `shutdown_host_shape` | gate table, engine overwrite of reason and timeout, status table |
| Strict receive: `parse_packet_strict` (flags 1 to 5, type at most 8, zero versions on a non-negotiation message once a pair is negotiated), `negotiate::parse_reply_strict` (one version per list), `split_packets` (several messages per read, zero ring padding under a header dropped, any other tail yielded once for the caller to count), `IcChannel::with_strict_receive` and `take_inbox_messages` | `ic/mod.rs`, `ic/negotiate.rs`, `services.rs`, `vm/channels.rs` (three lines) | `strict_receive` | an independent oracle over 20 000 seeded buffers, 20 000 seeded `split_packets` buffers (nothing lost, nothing invented), 20 000 seeded reads into a strict engine |
| KVP: `stage_host_item` and the push of pool 0 then pool 3 after the negotiation (bounded by `max_pending_kvp`), no timer harvest under the push, `request_harvest` as the on-demand read, `kvp_timeout_ms` 750 (enumerate) and 2 000 (set, delete) | `ic/engine.rs`, `ic/kvp.rs` | `kvp_push`, `kvp_op_timeouts` | order 0, 0, 3; cap; renegotiation pushes again; timeouts expire at 750 and 2 000 ms |
| Transaction ids start at 1 | `ic/engine.rs` | `txn_from_one` | first id 1 versus 0 |
| Instance GUIDs, table A | already what `OfferProfile::WindowsShaped` offered; now pinned against the host's table text | none | `vm/offers/tests.rs` |

Not done, deliberately: the immediate negotiation with a 60 s retry (section 6 item 6, second bullet: the monitor still sends
it 300 ms after the open, and a renegotiation after `Event::Disconnect` uses the same delay), the heartbeat host states 4 and 5,
the resume reconnect of time sync, `vmwp.exe`, VSS, the guest interface and RDV. The check that a type-0 message carries
all-zero versions (section 2, row "Reply header versions on negotiate") is not in `parse_packet_strict`: it was not in the list
of what to implement, and a real guest's reply header was not seen. The 28-byte sample's second u64 is the reference clock and
its third field is written as zero; the note says the request length was not visible in the decompile, so the 28 is the reply
buffer size and the field meanings are **inferred**. The fuzz in `engine/tests.rs` (`fuzz_once`) now draws a random
`HostPolicy` as well. Two mutations were applied to a copy, seen to fail and reverted: dropping the 16-byte reply bound
(`a_reply_over_16_bytes_is_refused_under_windows_and_accepted_under_linux` and the `hardening_windows` row fail) and letting
the back-off level reach `miss_limit` instead of `miss_limit - 1` (`five_timeouts_at_1_2_4_8_16_seconds_...` fails).

## 9. The flag and the negotiation timing (2026-12-20)

Section 8 left two things open: nothing set the policy from the command line, and the negotiation request still went out 300 ms
after the open with no retry. Both are now done, offline; **every behaviour is from decompile of the host binaries and no
Windows guest has run**.

**Flag.** `hvworker run --ic-host-shaped` (opt-in, off by default) sets `VmConfig::ic_engine_config` to
`EngineConfig::windows_host()` through `VmConfig::with_ic_host_shaped`, which `cli::device_config` calls. It needs
`--guest-dialect windows` (the engine's profile is the dialect's, and the policy is ignored under the Linux profile): without it
the parser refuses with `--ic-host-shaped needs --guest-dialect windows`, a second copy is refused as `given twice`, and a
Multiboot run refuses it with the other Windows options. Windows dialect alone still gives the default engine configuration, so
a run without the flag is as before. The flag adds lines to `--help` and changes none (`linux_golden_cli` passes unchanged).
There is still no `--guest-clock`: with the flag the time-sync cadence is the host's 5 s, but a sample is sent only if the
library caller supplied a clock (owner decision W15).

**Negotiation timing (section 6 item 6, second bullet).** A new switch `HostPolicy::immediate_negotiation` (off in
`HostPolicy::OFF`, on in `HostPolicy::HOST`; the engine itself does not read it). The monitor reads it through
`EngineHost::immediate_negotiation` when it builds a channel and calls `IcChannel::with_immediate_negotiation`. Such a channel
under the Windows-shaped profile (a Linux-profile channel ignores it): writes the negotiation request at the first servicing
pass at or after the open, with no 300 ms wait; writes the same request again when the guest has not answered within 60 s
(`services::HOST_NEGOTIATE_RETRY`) and every 60 s after that until it answers, logging `negotiation timed out`; names the
retry as its next due time (`IcChannel::negotiation_due`), so the monitor wakes for it; and after `IcChannel::renegotiate`
(an `Event::Disconnect`) sends at once and counts the 60 s from that send. Without the switch `NEGOTIATE_DELAY` (300 ms), no
retry and the unchanged `negotiation_due` apply, for the Linux profile and for the default Windows engine alike. The 60 s and
"immediate" are the doc's reading of the host; whether the host retries the very request unchanged (transaction id included)
is **inferred**: the retry here repeats the same bytes.

**Tests.** `services/tests.rs`: an immediate channel at the instant it opened, the retry at exactly 60 s and not 1 ns before
(fake clock), a second retry, no more once answered, the renegotiating channel, and the three configurations that keep the
300 ms delay (default Windows, Linux with the switch, Linux without). `vm/monitor_tests.rs`, module `engine_wiring::host_shaped`,
through the real `Monitor` (channel discovery, servicing pass, engine) with a scripted guest and a manual clock: the 60 s retry
and the monitor's wake for it; the default Windows dialect unchanged; and one full session on all four channels: negotiation at
once, KVP items staged before the negotiation pushed in order and none harvested by timer in the next minute, heartbeat 2, 4, 6
at 2 s, time sync first sample `FLAG_SYNC` then a plain sample at 5 s, heartbeat timeouts at 1 s and 2 s with the guest still
responsive and no disconnect, a restart refused (`Unsupported`, nothing sent) for a shutdown channel that negotiated message 1.0,
the monitor's power-off request carrying reason `0x80000000` and timeout 0, and a reply status of 5 read as `0x80004005`.
`cli/tests.rs`: the flag is off by default, selects the host preset (cadences and every switch), is refused without the Windows
dialect, repeated or under Multiboot; `tests/device_combinations.rs` lists it. `windows_guest_model.rs` was not changed: its rig
is a transcription of the monitor's channel glue, not the monitor, so the monitor-path tests above are the right place.

**Mutations (applied to a copy, seen to fail, reverted).** Changing the retry comparison from `now >= sent + 60 s` to
`now > sent + 60 s` fails `an_immediate_channel_sends_the_request_at_the_instant_it_opened_and_retries_every_sixty_seconds` and
the monitor retry test. Making the monitor's call to `with_immediate_negotiation` unreachable (`&& false`) fails the monitor
retry test and the full session test.

**Not done.** No ignored real-partition test: a partition test of this needs a guest that does the VMBus contact, offers and
channel open itself, and no stub in the tree does (the stubs are a few instructions of 32-bit code, and the Linux kernel runs
the Linux profile, which the flag refuses); building that is a boot-protocol project, not a test. The heartbeat host states 4
and 5, the resume reconnect, `vmwp.exe`, VSS, the guest interface and RDV stay as section 8 left them.
