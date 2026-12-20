# vmbkmcl.sys: PDB names against the labels the notes use (2026-12-20)

Status: **from the Ghidra project `hyperv`**, program `vmbkmcl.sys` (336 functions, 0 `FUN_` after the PDB of
`docs/ghidra-symbols-2026-12-20.md`). Each row was read back from the program at the cited address. The labels in the left
column are the ones that `docs/ghidra-vmbkmcl-findings.md` and the sibling notes in `docs/` used; they are `FUN_<address>`
labels, plus exports that already had a name.

## Scope and a limit

The earlier sessions left 89 non-`FUN_` names in the program (hand-set renames). The PDB application replaced names at those
addresses, and the project is not versioned, so **the old text of those 89 labels cannot be recovered and no old-to-new table
exists for them**. Only labels that a document cites can be mapped: those are below (29 addresses checked). The hyperward
worktree docs do not mention vmbkmcl at all (searched `docs/` and the notes folder), so nothing there needs mapping.

## Table (old label in the notes, then the name at that address now)

| Address | Old label | PDB name |
|---|---|---|
| `0x140001120` | `VmbPacketSendWithExternalMdl` | same (export) |
| `0x140001200` | `FUN_140001200` | `OutSendPacket` |
| `0x1400016f0` | `FUN_1400016f0` | `InpBatchProcessAndEnqueue` |
| `0x140001bf0` | `FUN_140001bf0` | `OutpTrySendControlPacket` |
| `0x140002570` | `FUN_140002570` | `OutpTrySendCompletionPacket` |
| `0x140002840` | `FUN_140002840` | `InCompletePacket` |
| `0x140003138` | `FUN_140003138` | `PkCompleteInsertion` |
| `0x1400031a4` | `FUN_1400031a4` | `PkWritePacketFooter` |
| `0x1400037f0` | `FUN_1400037f0` | `OutSetupGpaDirectPacket` |
| `0x140003860` | `FUN_140003860` | `PkGetSendBufferEx` |
| `0x140004530` | `FUN_140004530` | `VmbChannelInitSetMaximumPacketSize` |
| `0x14000574c` | `FUN_14000574c` | `InpAllocatePacket` |
| `0x140005a18` | `FUN_140005a18` | `InpBuildDeferredDataPacket` |
| `0x140005c98` | `FUN_140005c98` | `InpFillAndProcessQueue` |
| `0x140005dd0` | `FUN_140005dd0` | `InpFillQueue` |
| `0x140006be0` | `FUN_140006be0` | `InpProcessingDpcRoutine` |
| `0x140008794` | `FUN_140008794` | `OutCopyAndSendPacket` |
| `0x1400088a8` | `FUN_1400088a8` | `OutInitializeQueue` |
| `0x140008f8c` | `FUN_140008f8c` | `OutpAllocateHandle` |
| `0x1400096bc` | `FUN_1400096bc` | `VmbChannelSendMultipleBufferSynchronousRequest` |
| `0x1400098f0` | `VmbPacketAddTransferPageRanges` | same (export) |
| `0x140009ac0` | `VmbPacketSend` | same (export) |
| `0x140009b70` | `VmbPacketSendWithExternalPfns` | same (export) |
| `0x140009c60` | `VmbPacketSendWithTransferPageRanges` | same (export) |
| `0x140009d60` | `FUN_140009d60` | `KmclSendSignal` |
| `0x140009db0` | `VmbChannelSendInterrupt` | same (export) |
| `0x14000a5e0` | `FUN_14000a5e0` | `KmclpClientFindVmbusAndUnlock` |
| `0x14000a9e8` | `FUN_14000a9e8` | `KmclpClientOpenChannel` |
| `0x14000da3c` | helper (unnamed in text) | `KmclpSynchronousIoControl` |
| `0x14000e4a0` | `VmbChannelEnable` | same (export) |
| `0x14000f290` | | `VmbChannelAllocateBounceBuffer` |
| `0x14000f5e0` | `VmbChannelGetRingBuffer` | same (export) |
| `0x14000f6c0` | `VmbChannelGetVMBusInterface` | same (export) |
| `0x140010cc4` | `FUN_140010cc4` | `DvAllocateHandleEntryWithoutResizing` |
| `0x140010eec` | `FUN_140010eec` | `PkCompleteRemoval` |
| `0x140010ff4` | `FUN_140010ff4` | `PkSendPacketSimple` |
| `0x1400110cc` | `FUN_1400110cc` | `PkSendPacketTransferPage` |
| `0x140011260` | `FUN_140011260` | `PkpInitRingBufferControl` |
| `0x140011318` | `FUN_140011318` | `PkpValidatePointer` |
| `0x1400113c8` | `FUN_1400113c8` | `PkCreateGpaRangesEx` |
| `0x1400115c0` | `FUN_1400115c0` | `PkParseGpaRanges` |
| `0x1400116b8` | `FUN_1400116b8` | `PkSendPacketGpaDirect` |
| `0x140011860` | `FUN_140011860` | `PkSendPacketGpaDirectList` |
| `0x140011a08` | `FUN_140011a08` | `PkInitializeRingBuffer` |
| `0x140011b64` | `FUN_140011b64` | `PkpDoubleMapBuffer` |
| `0x140011eb0` | guard-dispatch thunk | `_guard_dispatch_icall` (unchanged) |

Where a note says "name X was inferred from behaviour", the PDB name agrees with the inferred role in every row above (ring
control `Pk*`, outgoing `Out*`, incoming `Inp*`, KMCL client `Kmclp*`); no row contradicts a finding.

## Other documents that cite these addresses

- `docs/ghidra-vmbkmcl-findings.md`: the `FUN_` labels above (it was not edited; this file is the map).
- `docs/ghidra-synthvideo-input-findings.md`: `FUN_1400096bc`, the synchronous wait helper, is
  `VmbChannelSendMultipleBufferSynchronousRequest`.
- `docs/ghidra-netvsc-datapath-findings.md`: cites vmbkmcl `0x140001120` (`VmbPacketSendWithExternalMdl`), unchanged.
