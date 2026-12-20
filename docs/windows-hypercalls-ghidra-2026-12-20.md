# Hypercalls the Windows kernel and VMBus stack issue (read from Ghidra with PDB names, 2026-12-20)

Status: read-only reverse engineering with the Ghidra MCP (project `hyperv`). Nothing was run, patched or copied out of
`C:\Windows\System32`. Names are the Microsoft public symbol names (ntkrnlmp.pdb with types; winhvr.pdb and vmbus.pdb are
public-only) now applied to the programs; call codes are constants read from the decompiler or from the instructions at the call
site. "TLFS name" in brackets is **from memory** and is marked as such: the function name is the evidence, not my recollection of
the specification. No decompiler output is kept; the conditions below are short summaries.

Binaries: `ntoskrnl.exe` (ntkrnlmp.pdb, GUID+age `21A72870B43DE2BD731DCBDAA3A5643F1`), `winhvr.sys` (`4F8997A7B9AEE80EA744653A1E00E5AE1`),
`vmbus.sys` (`E47F79437F994601A75F03E81D1003181`); addresses are image-relative to base `0x140000000`.
`vmbkmcl.sys` contains no hypercall and no `WinHv*` call (scan of every function). `vmbusr.sys` (root side) was not scanned.

## 1. How a call is built

- Single choke point in the kernel: `HvlInvokeHypercall` (`0x140219e70`) calls through the page pointer `HvcallCodeVa`
  (`0x141201858`) with RCX = control word, RDX = input GPA (or the fast operand), R8 = output GPA (or second fast operand).
  It only adds an ETW timestamp around the call; it never looks at the status.
- `HvlInvokeFastExtendedHypercall` (`0x140219920`): the XMM-register fast form; it calls `HvcallpExtendedFastHypercall`
  (`0x1406c43e0`) or `...WithOutput` (`0x1406c4440`). Control word and operand block are the same as the slow form's header.
- Direct users of `HvcallCodeVa` that bypass the two wrappers: `HvlSendSyntheticClusterIpi` (`0x1402c5fe0`),
  `HvlUpdatePerformanceStateCountersForLp` (`0x1403b6cb0`) and a boot routine `FUN_140bf5610` (not examined).
- Control word: bits 15:0 call code; **bit 16 = fast** (`0x1xxxx`); **bit 31 = nested** (set by `winhvr` when `WinHvpNested`,
  by `vmbus` when a per-adapter byte at `+0xb9` is set); rep and header-size fields otherwise as in the TLFS.
- Status: low 16 bits of RAX. winhvr converts a non-zero status to NTSTATUS `0xC0350000 | status`; when the hypervisor is not
  connected it returns `0xC0351000` without calling.
- Direct-call wrapper functions in `winhvr`: `WinHvpFastHypercall` (`0x140002c20`, adds the fast bit),
  `WinHvpSimplePoolHypercall_CallViaMacro` (`0x1400022c0`, buffer-pool slow call), `WinHvpRepPoolHypercall_CallViaMacro`
  (`0x1400016c0`), `WinHvpRangeRepHypercall`, `WinHvpSpecialListRepHypercall`, `WinHvpVariableHeaderHypercall`,
  `WinHvpAllocatingHypercall` (retries on insufficient memory, root side).

## 2. Calls in the guest boot and run path (ntoskrnl)

All gated as stated; "unchecked" means the caller does not read the status.

| Code (control word) | Function, address | Code derived | Gate | Status handling |
|---|---|---|---|---|
| `0x0046` slow, 1 output page | `HvlpDetermineEnlightenments` `0x140589e3c` | literal `0x46`; result stored to `HvlPartitionId` | leaf `0x40000003` EBX bit 1 | **unchecked**: the first output qword is stored whatever the status |
| `0x8001` slow, input 0, 8 byte output | `HvlpQueryExtendedCapabilities` `0x14058a468`, called from the same routine | literal | none, always after the hypercall page is up | status 0 required (`== 0` test); any other status leaves the mask 0, kernel continues |
| `0x10001` fast (`0x0001`) | `HvlSwitchVirtualAddressSpace` `0x1403cdc00` | literal `0x10001` | recommendation flags of leaf 4 EAX bit 0 | unchecked (void) |
| `0x0002` slow | `HvlpSlowFlushAddressSpaceTb` `0x14043c474` | literal `2` | leaf 4 EAX bit 0 or 1 | unchecked |
| `0x10002` fast-extended | `HvlpFastFlushAddressSpaceTb` `0x14021b334`, `HvlFlushTbAllPartitions` `0x1402c9630` (flags value `0x213`) | literal | leaf 3 EDX bit 4 and bit 28 | unchecked |
| `0x0003` slow and fast-extended | `HvlFlushRangeListTb` `0x140219450` | literal `3` stored in the header block | leaf 4 EAX bit 0 or 1 and range count under 12 for the fast form | unchecked |
| `0x0013` / `0x10013` | `HvlpSlowFlushAddressSpaceTbEx` `0x1406af88c`, `HvlpFastFlushAddressSpaceTbEx` `0x1402c6e74` | literal `0x13` | extended-mask test on `HvlpFlags` (specific bit not traced) | unchecked |
| `0x0014` / `0x10014` | `HvlpSlowFlushListTbEx` `0x1402c5d20`, `HvlpFastFlushListTbEx` `0x1402c7044` | literal `0x14` (fast); slow code taken from a register loaded with `0x13` (`0x1402c5f8f`), not resolved | same | unchecked |
| `0x10008` fast (`0x0008`) | `HvlNotifyLongSpinWait` `0x140215be0` | literal | leaf 4 EBX > 0 (spin count) | unchecked |
| `0x1000a` fast (`0x000a`) | `HvlInvokeHypervisorDebugger` `0x1403cbe6c` | literal | `HvlHypervisorConnected` and (not root, or root flag) | unchecked |
| `0x1000b` fast (`0x000b`) | `HvlSendSyntheticClusterIpi` `0x1402c5fe0` (direct through `HvcallCodeVa`) | literal; slow form `0x0b` is built but the VP-identity-mapped check decides | `HvlpFlags` sign bit and `KiActiveGroups`, then `HvlpVirtualProcessorsIdentityMapped` (recommendation bit not traced) | non-zero status becomes `0xC0000001` (`STATUS_UNSUCCESSFUL`) |
| `0x0015` / `0x10015` | `HvlpSlowSendSyntheticClusterIpiEx` `0x1402c5710`, `HvlpFastSendSyntheticClusterIpiEx` `0x1402c6108` | literal `0x15` | extended masks and more than one processor group | non-zero becomes `0xC0000001` |
| `0x0009` | `HvlParkedVirtualProcessors` `0x1402c67c4` | literal `9` in the header block | `HvlEnlightenments` sign bit (bit 7) and a `HvlpFlags` field | unchecked here; guest use not established |
| `0x8005` slow, input `{5,1,gpa}` | `HvlpSetupSchedulerAssist` `0x140583a98`, called from `HvlEnlightenProcessor` `0x1404d8b6c` | literal | per-processor scheduler-assist page pointer (PRCB `+0x8eb8`) non-null; its gate for a guest was not traced | unchecked |
| `0x100ee` fast | `HvlUpdatePerformanceStateCountersForLp` `0x1403b6cb0` | literal | not traced (root-side power code) | non-zero converted by `HvlpHvToNtStatus` |

TLFS names, **from memory**: `0x01` SwitchVirtualAddressSpace, `0x02` FlushVirtualAddressSpace, `0x03` FlushVirtualAddressList,
`0x08` NotifyLongSpinWait, `0x0a` InvokeHypervisorDebugger, `0x0b` SendSyntheticClusterIpi, `0x13` and `0x14` the Ex flushes,
`0x15` the Ex IPI, `0x46` GetPartitionId, `0x8001` extended capability query. The PDB function names agree with all of them
(`HvlSwitchVirtualAddressSpace`, `HvlpSlowFlushAddressSpaceTb`, `HvlNotifyLongSpinWait`, `HvlInvokeHypervisorDebugger`,
`HvlSendSyntheticClusterIpi`, `HvlpQueryExtendedCapabilities`, global `HvlPartitionId`).

`0x8001` output bits as the kernel uses them: bit 1 -> enlightenment flag `0x200000`; bit 2 -> `0x400000` (and `0x8400000` with
bit 7); bit 3 -> flags `0x180000`; bit 4 -> `0x8000`; bit 5 -> `0x10000`; bit 6 -> `0x200000`. A zero mask is safe.

Root-only calls found in the same functions (not part of a guest boot; function names only): `0x6c` `HvlpMapStatisticsPage`, `0x6f`
`HvlSetQpcBias`/`HvlSetHpetConfig`, `0x76` `HvlpStartLogicalProcessor`, `0x78` `HvlQueryNumaDistance`, `0x79`/`0x7a`
`HvlpUpdateLpcbIndex`/`HvlpGetLogicalProcessorProperty`, `0x7b` `HvlpQueryHypervisorSchedulerType` (and `HvlpCheckTscSync`),
`0x7d` `HvlUnmapDeviceInterrupt`, `0x82` register device id, `0x84` `HvlEnterSleepState`, `0x86` `HvlPrepareForHibernate`, `0x87`
`HvlNotifyAllProcessorsStarted`, `0x8e` `HvlCollectLivedump`, `0x97` `HvlpInvokeGetPageListHypercall`, `0x99`
`HvlpStartVirtualProcessor`, `0x9b` `HvlpInitializePowerStatistics`, `0x9c` `HvlpSetPowerProperty`, `0xaa`
`HvlGetDeviceCapabilities`, `0x101`, `0x104`, `0x8004` `HvlSetupPhysicalFaultNotificationQueue`, the `0x100xx`/`0x101xx`
fast-extended IOMMU/PASID codes, `0xbc`/`0xf7` add/remove physical memory.

## 3. VMBus and partition-interface calls (winhvr.sys, vmbus.sys)

| Code | Function, address | Code derived | Status handling |
|---|---|---|---|
| `0x5c` PostMessage (slow, input page: connection id, message type, size, up to `0xF0` payload bytes) | `WinHvPostMessage2` `0x140005ef0` (`WinHvPostMessage` `0x140004150` forwards to it); also `MvmpSendMessageSynchronous` `0x140010fbc` in vmbus.sys | literal `0x5c` via `WinHvpSimplePoolHypercall_CallViaMacro`; vmbus builds the word itself in `MvmpIssueHypercall` `0x140010d9c`: `code | fast<<16 | nested<<31` | winhvr: size over `0xF0` or flags non-zero -> `0xC000000D` without a call; hypervisor status returned as `0xC0350000|st`. vmbus `PncSendMessage` `0x140016fa0`: `0xC0350013` and (`0xC0350012` in one state) become `0xC000009A`, other negatives pass through. `MvmpSendMessageSynchronous` on the raw status: 0 success; **0x13 always retried after a stall; 0x12 retried unless a mode word is 1; 2 and everything else fail** |
| `0x5d` SignalEvent (fast: connection id u32, flag number u16) | `WinHvSignalEvent` `0x1400025e0` (used by `BusChSendInterrupt` `0x140001120`); `MvmSignalChannel` `0x140010190` (fast flag passed as 1); two further vmbus send-side callers at `0x14000cfa0` and `0x14000cce0` (names omitted) | literal `0x5d` through `WinHvpFastHypercall` (word `0x1005d`) | return value of `WinHvSignalEvent` is ignored by `BusChSendInterrupt`; non-zero would be `0xC0350000|st` |
| `0xc1` PostMessageDirect | `WinHvPostMessageDirect` `0x140005fe0` | literal | no call from vmbus.sys seen |
| `0x100c0` fast-extended SignalEventDirect | `WinHvSignalEventDirect` `0x1400060e0` | literal `0x100c0`, 16 byte input, 8 byte output | status 0 required; non-zero `0xC0350000|st`; operands above 8 bits -> `0xC0350005` |
| `0xdb` ModifySparseGpaPageHostVisibility (rep, special list) | `WinHvModifySparseGpaPageHostVisibility` `0x140004be0`, called by `XPartVisMakeMdlHostVisible` `0x140017898` | literal | isolation-guest path only; not a plain guest boot |

`WinHvSetSint2`, `WinHvGetSintMessage2`, `WinHvSetEndOfMessage2`, `WinHvGetSintEventFlags2` and `WinHvAllocateOverlayPages` carry no
call code in the scan (they are register or overlay operations). The other `WinHv*` exports in winhvr are root-partition operations
(create/delete partition `0x40`/`0x43`, `0x41` initialise, `0x42` finalise, `0x4b` map GPA pages, `0x4c` unmap, `0x4d`, `0x4e` create VP, `0x4f` delete VP,
`0x56` clear virtual interrupt, `0x58` delete port, `0x5a` get port property, `0x5b` disconnect port, `0x95`/`0x96` create/connect port,
`0x94` assert virtual interrupt, `0x99` start VP, ...); they are not issued by a plain guest.

## 4. Comparison with `WINDOWS_EXPECTED_CALLS` (`crates/hvworker-vm/src/hypercall/status.rs`)

| Our entry | Result |
|---|---|
| `0x0001` address-space switch | confirmed: `HvlSwitchVirtualAddressSpace`, fast word `0x10001` |
| `0x0002` address-space flush | confirmed: slow `0x0002` in `HvlpSlowFlushAddressSpaceTb`, fast-extended `0x10002` in `HvlpFastFlushAddressSpaceTb` and `HvlFlushTbAllPartitions` |
| `0x0008` long spin wait | confirmed: `HvlNotifyLongSpinWait`, `0x10008` |
| `0x000a` "identity not established" | now established by the PDB name: `HvlInvokeHypervisorDebugger` (`0x1000a`); gated by `HvlHypervisorConnected` |
| `0x0046` GetPartitionId | confirmed; output stored to `HvlPartitionId` and **status not checked** |
| `0x8001` extended capability query | confirmed; status must be 0, anything else is tolerated (mask 0) |
| not in our list | `0x0003`, `0x000b`, `0x0013`, `0x0014`, `0x0015`, `0x0009`, `0x8005`, `0x5c`, `0x5d` (the last two are VMBus), `0x100c0`, `0xc1`, `0xdb` (isolation) |

## 5. Proposed changes for a later agent (nothing was edited here)

1. Replace the "unconfirmed, from memory" source strings of the six existing entries with this document; rename `0x000a` to
   InvokeHypervisorDebugger (source: PDB function name) and drop the "identity not established" wording in `hypercall.rs` docs and
   matrix H13.
2. Add entries for `0x0003` (flush list), `0x000b` (cluster IPI), `0x0013`/`0x0014`/`0x0015` (Ex forms), `0x0009` and `0x8005`,
   each with its gate (recommendation bit or condition in section 2), so the log names them when a Windows guest issues one.
3. Add a second small table or field `status_tolerated`: `0x0046` ignores status, `0x8001` needs 0 else mask stays 0, the flush,
   switch, spin-wait and debugger calls ignore status, the IPI calls map any non-zero status to `STATUS_UNSUCCESSFUL`.
   For `0x0046` return a valid partition id: the kernel stores the output page even when the status is an error, so an
   unimplemented answer leaves `HvlPartitionId` holding whatever the output page contained.
4. Record the control-word bits in the decoder: bit 16 fast, **bit 31 nested** (the guest sets it from its own nested state), and
   do not reject a call code whose low 16 bits are known only because bit 31 is set.
5. VMBus (separate from the kernel list): add `0x5c` PostMessage (input: connection id u32, reserved u32, message type u32, size
   u32, payload up to `0xF0` bytes; the guest retries on status `0x13` and, in most states, `0x12`) and `0x5d` SignalEvent (fast,
   connection id and flag number), with the status table values `0x12`/`0x13` marked "from memory" until the TLFS copy is
   catalogued.
6. Open: the gate of `0x8005` for a guest; the slow code used by `HvlpSlowFlushListTbEx`; the call code behind
   `HvlWakeVirtualProcessors` (variable); `FUN_140bf5610`, which also reads `HvcallCodeVa`; whether Windows 11 guests issue `0x0009`.

## 6. Implemented (2026-12-20)

Section 5 items 1, 2, 3 and 5 are in `crates/hvworker-vm/src/hypercall/status.rs` and `hypercall/tests.rs`; nothing was run
against a Windows guest, so everything here is still "from decompile".

- `WINDOWS_EXPECTED_CALLS` has 15 entries in code order: `0x1`, `0x2`, `0x3`, `0x8`, `0x9`, `0xa`, `0xb`, `0x13`, `0x14`, `0x15`,
  `0x46`, `0x5c`, `0x5d`, `0x8001`, `0x8005`. Each name says whether it is a PDB function name or a TLFS name that is
  unconfirmed and from memory; `0x000a` is `HvlInvokeHypervisorDebugger` and the "identity not established" wording is gone from
  the table (matrix H13 and `ghidra-ntoskrnl-hv-findings.md` were not edited).
- `WINDOWS_TOLERATED_STATUS` and `guest_reaction(code, status)` record, per code, what the guest does with a status: `0x46`
  ignores it; `0x8001` tolerates any non-zero status (the mask stays 0); `0xb` and `0x15` turn a non-zero status into
  `0xC0000001`; `0x5c` retries `0x13` always and `0x12` unless a state word is 1 and fails on `0x2` and every other status;
  `post_message_rejected_before_call` is the `winhvr` check (size over `0xF0` or non-zero flags). The flush, switch,
  spin-wait, debugger, `0x9`, `0x5d` and `0x8005` rows are "ignored". The values `0x12` and `0x13` are from the decompile
  only (their TLFS names stay unconfirmed, from memory). The handler does not consult the table.
- `0x5c` and `0x5d` are served by the handler's VMBus arms (status 0, never counted as refused, never named in the
  "expected hypercall code" log line); `VMBUS_SERVED_CODES` and `served_by_vmbus` say so and tests compare the list with what
  the handler answers over all 65,536 codes.
- Every unserved call is still answered `0x0002` (this document gives no other value). The nested bit 31 is not part of the
  call code (`call_code` masks 16 bits); a test pins that in the Windows profile.
- Tests (`hypercall::tests::windows_doc`): names against this document, every reaction table-driven, the `0x5c` pre-call
  check, the served-versus-refused consistency, and a seeded fuzz of 20,000 control words (fast, nested, rep and reserved
  bits). Two mutations were applied and seen to fail: `0xb` on-error changed to ignored, and `0x5d` removed from the served list.
