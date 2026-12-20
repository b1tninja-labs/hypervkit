# Microsoft symbols for the Ghidra analysis binaries (2026-12-20)

Owner-authorised scope: PDBs for Microsoft binaries already on this host, from the Microsoft public symbol
server (https://msdl.microsoft.com/download/symbols), into a cache outside every repository:
`D:\temp\claude\s\783438191693\scratchpad\symcache\<pdb>\<GUID><age>\<pdb>` (same layout as a symbol store; the
scratchpad can be cleared by a reboot or cleanup, copy it if it should last).

Host state before: no `_NT_SYMBOL_PATH`; Windows SDK debuggers present (`C:\Program Files (x86)\Windows Kits\10\Debuggers\x64`
has symchk.exe, symsrv.dll, dbghelp.dll, not used); Ghidra 12.0.4 at `C:\ghidra_12.0.4_PUBLIC`, MCP bridge reachable on
127.0.0.1:8089 (project `hyperv`).

Method: CodeView (RSDS) record read from each PE debug directory (read-only parse, nothing copied out of System32);
GET with `User-Agent: Microsoft-Symbol-Server/10.0.0.0`; each file checked for the MSF 7.00 magic and its GUID read back
out of the PDB info stream (all matched; the PDB's own age counter differs from the debug-directory age, as usual).
The server key uses the debug-directory age (1 everywhere here).

## Results

All 28 downloads returned HTTP 200 and are valid PDBs with matching GUID. Every one except ntkrnlmp.pdb is
PUBLIC-only (type stream empty: names and addresses, no types, locals or parameters). ntkrnlmp.pdb carries a type stream.

| binary | pdb | GUID+age | bytes | kind |
|---|---|---|---|---|
| vmbus.sys | vmbus.pdb | E47F79437F994601A75F03E81D1003181 | 241664 | public |
| vmbkmcl.sys | vmbkmcl.pdb | BC5A593C7931609F9AAD028AF6677CB01 | 176128 | public |
| vmbusr.sys | vmbusr.pdb | 1557DCF2A8A08A03BEC0BD9EC97CF0041 | 315392 | public |
| storvsc.sys | storvsc.pdb | 4176538BB78DBC1518E75A725F9030B71 | 126976 | public |
| netvsc.sys | NetVsc.pdb | 58B2BCF1B04C872330D75481BA9B2E491 | 339968 | public |
| winhvr.sys | winhvr.pdb | 4F8997A7B9AEE80EA744653A1E00E5AE1 | 200704 | public |
| vid.sys | Vid.pdb | 3156DD0CA24FF46D085F0028AB7610D61 | 823296 | public |
| storvsp.sys | storvsp.pdb | 9EF80A87C62BD63E5AA6152BDF35BAAA1 | 274432 | public |
| vmwp.exe | vmwp.pdb | 85752295EA92963A5E5CF350E52748AD1 | 8712192 | public |
| vmms.exe | vmms.pdb | 40E4FDCF4CE45C254A1964C685CD720B1 | 29995008 | public |
| vid.dll | vid.pdb | 3134F53C94F1BD4DB485205994E172411 | 200704 | public |
| vmicvdev.dll | vmicvdev.pdb | 6F63067A37E1DCCB76C98A22249E97181 | 618496 | public |
| vmiccore.dll | vmiccore.pdb | 3D2CF413264F8F89FCE5AB48B8FAECFB1 | 782336 | public |
| vmbuspiper.dll | vmbuspiper.pdb | E0E49EFDF9E505002710D0838C2AE6811 | 192512 | public |
| vmicrdv.dll | vmicrdv.pdb | 7CF59DD6CF693BFF523A1854AB0A51CB1 | 454656 | public |
| icsvc.dll | icsvc.pdb | A8566C69DB7CE9E619139339AFAFC0D81 | 839680 | public |
| icsvcext.dll | icsvcext.pdb | 585DAFCC2D3138126152610CBD3209341 | 339968 | public |
| icsvcvss.dll | icsvcvss.pdb | BBD1466943486B0E1C14C44EEDB4D26F1 | 626688 | public |
| vmrdvcore.dll | vmrdvcore.pdb | 4511CB356AC3D7C7E47FEEC0E2CB563E1 | 684032 | public |
| rdvvmtransport.dll | rdvvmtransport.pdb | C11F90D1C88F622B0B8EA7FB2CC40E471 | 249856 | public |
| winhvplatform.dll | WinHvPlatform.pdb | F9F242CC17561718748B52387C9FAE891 | 782336 | public |
| vmcompute.exe | vmcompute.pdb | 7D99C62BD635488B9743CF708A5FADFF1 | 11005952 | public |
| vmuidevices.dll | VmUiDevices.pdb | 54168C862AD10A53DAEC05B80F29238B1 | 1380352 | public |
| vmchipset.dll | vmchipset.pdb | 4585A31CE97F4943B0BD771A5668A1321 | 2691072 | public |
| vmprox.dll | vmprox.pdb | 7A30CBCFB1B19522638283E7D5F70F5C1 | 716800 | public |
| vmdynmem.dll | vmdynmem.pdb | 0B827C9EC044213369C69A2C1DCF73D51 | 675840 | public |
| ntoskrnl.exe | ntkrnlmp.pdb | 21A72870B43DE2BD731DCBDAA3A5643F1 | 11554816 | with types |
| hvax64.exe | hvax64.pdb | 31C77568672EF911631A6B03C0E6E0A51 | - | HTTP 404 (not published) |
| hvix64.exe | hvix64.pdb | 20E5D8D9616C9E1FF099F40EE53342271 | - | HTTP 404 (not published) |
| hvloader.dll | hvloader.pdb | 6A0D8DC7BFFAD876C2800C6D4D8E228A1 | - | HTTP 404 (not published) |

vmfirmware.dll has no CodeView record (nothing to fetch). File versions from the PE resource were not read.

## Ghidra (project `hyperv`)

Ghidra was reachable. The analysers cannot reach the cache on their own (symbol server config is a GUI setting), so the
PDBs were applied from a script through the MCP (`DefaultPdbApplicator.applyNoAnalysisState`, which is what the "Load PDB
File" action runs), in a transaction, then the programs were saved. Applied to the 10 programs of the project that
match a downloaded PDB (the program's recorded PDB GUID/age equals the cache key):

| program | functions before | FUN_ before | functions after | FUN_ after |
|---|---|---|---|---|
| vmbus.sys | 530 | 527 | 530 | 0 |
| vmbkmcl.sys | 336 | 247 | 336 | 0 |
| vmbusr.sys | 798 (801 listed) | 798 | 801 | 0 |
| winhvr.sys | 443 | 239 | 443 | 0 |
| vid.dll | 261 | 38 | 264 | 0 |
| vmicvdev.dll | 850 | 842 | 1031 | 0 |
| vmiccore.dll | 1029 | 1021 | 1158 | 0 |
| vmbuspiper.dll | 159 | 149 | 163 | 0 |
| vmwp.exe | 13070 | 13052 | 15279 | 58 |
| icsvcext.dll | 397 | 391 | 420 | 0 |

(vmbusr.sys: before-total as reported by the open call was 801; the 798 is the FUN_ count.) Data type counts rose only slightly
(public symbols carry no types): e.g. vmbus.sys 82, vmbkmcl.sys 63, winhvr.sys 58 types after.
vmbkmcl.sys had 89 non-FUN_ names before (earlier session labels); the PDB names may have replaced some of those, so
check notes that cite a vmbkmcl function by name (addresses are unchanged).

Examples (address, before, after):
- icsvcext.dll 18000b7b0: (already RdvServiceMain)
- icsvcext.dll 180002c64: FUN_180002c64 -> `??$ReportFailure_Hr@$00@details@wil@@YAXPEAXIPEBD110J@Z`
- icsvcext.dll 1800124ec: FUN_1800124ec -> `?UnloadRdvVmTransport@ICRdvControl@@AEAAXXZ`
- vmbus.sys 140010ec4: FUN_ -> `MvmpReleaseGhcbPage`
- vmbusr.sys 14001b1e4: FUN_ -> `PkCreateGpaRangesEx`; vmbkmcl.sys 14000f290: FUN_ -> `VmbChannelAllocateBounceBuffer`
- winhvr.sys 1400063a0: FUN_ -> `WinHvSetSint`

## Not done

Not open in the Ghidra project, so not applied (PDB is in the cache): storvsc.sys, netvsc.sys, vid.sys, storvsp.sys, vmms.exe, vmicrdv.dll,
icsvc.dll, icsvcvss.dll, vmrdvcore.dll, rdvvmtransport.dll, winhvplatform.dll, vmcompute.exe, vmuidevices.dll,
vmchipset.dll, vmprox.dll, vmdynmem.dll, ntoskrnl.exe. For a GUI-wide effect, in Ghidra choose Edit > Symbol Server Config and
set the symbol storage directory to the cache path (same layout), then run Analysis > Auto Analyze with "PDB Universal"
enabled (or File > Load PDB File... for a single program) for full local/parameter data when a PDB has it.

## Update (later 2026-12-20): six more programs imported, PDBs applied

Imported read-only from `C:\Windows\System32` (nothing copied into any repository) into project `hyperv`, then each PDB from the
cache applied with `DefaultPdbApplicator.applyNoAnalysisState` (transaction per program). The program's recorded PDB GUID+age
equalled the cache key in every case. Function counts are internal functions (externals excluded; the bridge's
`get_function_count` includes them, e.g. 793 against 603 for netvsc.sys).

| program | project path | functions before | `FUN_` before | functions after | `FUN_` after | saved |
|---|---|---|---|---|---|---|
| netvsc.sys | /guest/netvsc.sys | 603 | 593 | 603 | 0 | yes |
| storvsc.sys | /guest/storvsc.sys | 115 | 110 | 115 | 0 | yes |
| Vid.sys | /Vid.sys | 1875 | 1872 | 1875 | 0 | yes |
| storvsp.sys | /storvsp.sys | 456 | 448 | 456 | 0 | yes |
| vmicrdv.dll | /vmicrdv.dll | 605 | 597 | 656 | 0 | yes |
| WinHvPlatform.dll | /WinHvPlatform.dll | 1218 | 1117 | 1377 | 0 | yes |
| ntoskrnl.exe | /ntoskrnl.exe | 31202 | 27958 | 31202 | 203 | **no** (see below) |

Keys used (cache path `<name>.pdb/<key>/<name>.pdb`): NetVsc `58B2BCF1B04C872330D75481BA9B2E491`, storvsc
`4176538BB78DBC1518E75A725F9030B71`, Vid (the `vid.sys` one) `3156DD0CA24FF46D085F0028AB7610D61` (the cache's other Vid key,
`3134F53C94F1BD4DB485205994E172411`, belongs to `vid.dll`), storvsp `9EF80A87C62BD63E5AA6152BDF35BAAA1`, vmicrdv
`7CF59DD6CF693BFF523A1854AB0A51CB1`, WinHvPlatform `F9F242CC17561718748B52387C9FAE891`, ntkrnlmp
`21A72870B43DE2BD731DCBDAA3A5643F1`. No PDB was downloaded in this pass.

Public PDBs carry no types for the drivers (data type counts stayed at 58 to 76); ntoskrnl.exe's PDB added about 7150 types
(80 to 7232).

- Auto-analysis state: netvsc.sys finished (54083 instructions). For storvsc.sys (0 instructions, as noted on 2026-12-19),
  Vid.sys, storvsp.sys, vmicrdv.dll and WinHvPlatform.dll `analysis_status` keeps reporting `analyzing: true`; call-graph and
  xref tools are unreliable there, the decompiler works. The PDB names still land on function entries.
- ntoskrnl.exe: PDB applied, auto-analysis still running when this was written (function count 31202, then 35490 and growing),
  and `save_program` answers "Unable to lock due to active transaction". It is **not saved**; applying again is not needed, but
  the save must be retried after analysis ends. Treat its names as unsaved.
- vmbkmcl.sys: old-to-new names for the addresses the notes cite are in `docs/vmbkmcl-pdb-names-2026-12-20.md`.
- Uses: `docs/netvsc-validator-ghidra-2026-12-20.md` (netvsc validators, P5, and a storvsc pass).

### Not done (after this update)

Still not imported, so not applied: vmms.exe, icsvc.dll, icsvcvss.dll, vmrdvcore.dll, rdvvmtransport.dll, vmcompute.exe,
vmuidevices.dll, vmchipset.dll, vmprox.dll, vmdynmem.dll; and the ntoskrnl.exe save above.

## Update (2026-12-20, third pass): ntoskrnl.exe saved, ten more programs imported, hypercall survey

- **ntoskrnl.exe**: auto-analysis ended (35669 functions); `save_program` then succeeded, so its ntkrnlmp names and about 7150
  types are now stored. Used in `docs/windows-hypercalls-ghidra-2026-12-20.md`.
- Imported read-only from `C:\Windows\System32` into project `hyperv` (project path `/<name>`), PDB from the cache applied with
  `DefaultPdbApplicator.applyNoAnalysisState` after checking that the program's recorded PDB GUID equals the cache key (a script
  aborts on mismatch; one early run did abort that way because the bridge ran it on the current program, not the one named).
  Internal functions (externals excluded):

| program | functions before | `FUN_` before | functions after | `FUN_` after | saved |
|---|---|---|---|---|---|
| icsvc.dll | 1361 | 1291 | 1523 | 0 | yes |
| icsvcvss.dll | 943 | 910 | 1057 | 0 | yes |
| rdvvmtransport.dll | 273 | 254 | 302 | 0 | yes |
| vmrdvcore.dll | 975 | 844 | 1038 | 0 | yes |
| vmprox.dll | 1011 | 998 | 1148 | 0 | yes |
| vmdynmem.dll | 1040 | 1032 | 1188 | 0 | yes |
| vmuidevices.dll | 2244 | 2236 | 2550 | 0 | yes |
| vmchipset.dll | 4446 | 4408 | 5004 | 1 | yes |
| vmcompute.exe | 15224 | 15123 | 18464 | 2 | yes |
| vmms.exe | 35163 | 35068 | 41933 | 84 | see below |

  Keys used are those of the table at the top of this file. The public PDBs add no types for these binaries.
- **vmms.exe**: the PDB is applied (84 names left as `FUN_`), but its auto-analysis was still running (42586 functions and
  growing) and `save_program` answered "Unable to lock due to active transaction" when this was written. Treat its names as
  unsaved until a later `save_program` succeeds.
- Nothing was refused by Ghidra. Tool note: `run_ghidra_script` and `run_script_inline` act on the *current* program, not the
  `program` argument; call `switch_program` first. The scripts directory carries stale failing scripts from earlier sessions whose
  compiler errors are echoed into every script result (about 6 KB); the failed ones (`P2`, `P5`, `P6`, `P8`, `PbCtx5`, `PbNv6`,
  `S2`, `must`) were moved to the scratchpad directory `ghidra_scripts_stale`, which did not stop the echo (Ghidra caches the list).

### Outstanding (after this update)

Save `vmms.exe` after its analysis ends. Not imported by request scope: nothing left from the earlier list. `hvax64.exe`,
`hvix64.exe` and `hvloader.dll` PDBs are still not published.
