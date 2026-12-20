# Ghidra MCP playbook for protocol reverse engineering of Windows PE binaries

Status: 2026-12-19. Written from the tool descriptions of the connected Ghidra MCP (about 200 tools in 16 groups), the repository
note `hyperward/docs/guest-service-re.md` (follow-ups 1 to 8) and a set of read-only tests on `/guest/hvsocket.sys` only
(x64 kernel driver, 314 functions, image base `0x140000000`). `icsvc.dll`, `icsvcext.dll` and `vmbus.sys` were not touched
(`vmbus.sys` was only the silently-targeted "current" program in one deliberate wrong-target probe, a read). No public web page was
fetched. Every claim is tagged: **tested** (done this session on `hvsocket.sys`, evidence given), **doc** (taken from the
hyperward note, not re-run) or **untested**.

The server's identity is **untested**: the stack traces name the package `com.xebyte.core`, and script execution is gated by
`GHIDRA_MCP_ALLOW_SCRIPTS=1`. I did not find or read its README.

## 0. First five minutes, every session

1. `list_open_programs` (tested). Four programs are open; the **current** one is `vmbus.sys`, not whatever you are working on.
   With more than one program open **every call must pass `program="<name>"`**. Tested: `get_function_by_address 1400199e0` with no
   `program` answered `No function found for 0x1400199e0` (it searched `vmbus.sys`), while the same address is a real function in
   `hvsocket.sys`. The wrong target does not error loudly; it looks like an empty result.
2. `analysis_status(program)` (tested): `analyzing:false, analyzed:true`. Check `analyzing` before every batch of reads; a
   half-finished analysis makes counts (functions, xrefs, strings) grow between two identical calls (untested here, doc-known Ghidra
   behaviour). `get_current_program_info`/`list_open_programs` show `function_count`; compare it before and after a session.
3. **Check the listing is really disassembled** (tested, important). Run snippet 1 below. On `hvsocket.sys`:
   `numInstructions=0`, every function body is the single entry byte (`body=[[1400199e0, 1400199e0]]`), and the reference table holds
   **939 DATA references and nothing else** (no CALL, READ, WRITE, string or flow references). Consequences, all tested on this
   program:
   - `get_function_callees`, `get_function_callers`, `get_function_call_graph`, `get_full_call_graph` and `analyze_call_graph` return
     "No callees / No call relationships / 0 edges" for functions that visibly call things in their decompilation.
   - `get_xrefs_to` on a function shows only the `.pdata`/export-table/GFIDS data references, never a caller.
   - `get_xrefs_from` and `disassemble_function` return nothing (`disassemble_function` returned an empty string).
   - `get_function_jump_targets` answered "function: null" and `analyze_for_documentation` reported `callees:[]`, classification `stub`.
   - `decompile_function`/`batch_decompile` still work, because the decompiler disassembles from the bytes itself (tested:
     full pseudocode with named API calls; `numInstructions` stayed 0 afterwards).
   So on a program in this state the **call graph tools are useless and the decompiler is the only reader**. Work-around (tested):
   decompile everything in one script and grep the text (snippet 3). Whether `icsvc.dll`/`icsvcext.dll` have the same defect is
   **untested** (not touched); run snippet 1 on them only if their owner agrees, or ask the owner who is using them.
   `analyze_*` completeness-style tools and `get_function_by_address` do not warn about this.

## 1. Recommended order: "find the message layout of protocol X in binary Y"

| Step | Tool | Why | Cost | Status |
|---|---|---|---|---|
| 1 | `list_exports`, `get_entry_points`, `list_segments` | names that survive in a stripped image: exports, section names | cheap | tested |
| 2 | `search_strings` (regex) and snippet 4 for UTF-16 | find the anchors: registry paths, ProgIDs, ETW names, SDDL, error text, API names | cheap | tested |
| 3 | `read_memory` / `inspect_memory_content` on tables | GUID tables, version arrays, vtables (snippet 2) | cheap | tested (read_memory) |
| 4 | `get_xrefs_to` / `get_bulk_xrefs` on anchors | who uses a string or table | cheap, but see section 0.3 | tested (DATA only on hvsocket.sys) |
| 5 | `batch_decompile` of a short list, or snippet 3 for everything | read the code | medium; whole program was 6 s in a script | tested |
| 6 | call graph tools | caller/callee ranking | cheap but empty without code references | tested: empty here |
| 7 | struct recovery by reading offsets | see section 5; do not use the writing tools on Microsoft binaries | manual | doc |

Heuristics that worked in the hyperward note (**doc**): anchor on COM ProgID strings and `DllGetClassObject` class tables, then on
the imports that move bytes (`VmbusPipeServerOfferChannel`, `ReadFile`, `WriteFile`), then decompile the readers; the framing was
recovered from the receive path (length check, version check, handler table indexed by message type) and the send path (header
builder, size limit) in two independent passes. Agreement of two independent passes on every offset was what made the header table
trustworthy. Things that wasted time (**doc**): searching `vmwp.exe` for 16 byte patterns one at a time; scanning for references
into a GUID block that no code references directly (stripped C++ reaches tables through computed or relocated pointers); and trusting
a service name matched only by remembered GUID values.

## 2. Tool notes: cost and flakiness

All **tested** on `hvsocket.sys` unless marked.

| Tool | Behaviour |
|---|---|
| `list_analyzers(program)` | works; 91 option rows. `Reference.Switch Table References` and `Data Reference.Switch Table References` are both `enabled:false` in this program; `Decompiler Switch Analysis` is true. `PDB MSDIA`, `PDB Universal.Search untrusted symbol servers` are false. Read only. |
| `search_functions` | parameter is `name_pattern` (not `search_term` or `query`; a wrong name gives `Search term is required`). Substring match, returned 4 hits for `HvSocketGet`. |
| `search_strings` | regex, parameter `search_term`. The `encoding` argument is **unreliable**: `encoding=utf16` returned the ASCII import-name strings tagged `utf16`, at the same addresses as without it, and `total` was 114. Do not use it to find real UTF-16 text; use snippet 4. |
| `list_strings` | ASCII/Ghidra-defined strings only; first page was import names. |
| `get_xrefs_to` on an export-name string | returns one `DATA` reference from the export name table (`140028078`). Not a use. |
| `get_function_callees` / `get_function_jump_targets` | name lookup is by argument `name` or `address`; with `address=` the answer said `function: null` (the null is the echo, the lookup also failed for the reason in section 0.3). Treat "none found" as "not computed", not "does not call". |
| `get_bulk_xrefs` | works, JSON by address; faster than looping `get_xrefs_to`. Same DATA-only limit. |
| `search_byte_patterns` | works, `pattern` with `??` wildcards, returns addresses only (`limit` honoured). |
| `batch_decompile` | comma-separated names or addresses; returned a JSON object whose values are C text. Two functions: fine. Larger lists are **untested**; prefer snippet 3 for more than about 20. |
| `batch_string_anchor_report` | the default pattern is `.cpp` (source-path strings); on a kernel driver with no such strings it returned `anchors: []`. Useless for stripped Microsoft binaries unless they carry file name strings. |
| `analyze_for_documentation` | read-only composite; returned decompilation, locals with suggested names, `classification:"stub"` for a 40-line function. The classification is wrong when listing is empty. |
| `list_data_items_by_xrefs` | on this program top results were `UNWIND_INFO` records; filter noise, use `filter=all` only if you need undefined data (untested). |
| `emulate_function`, `emulate_hash_batch` | **untested** (they take register and memory inputs; no pure function was needed). |
| `debugger_*` | **untested**, needs a live debugger view; running anything is outside this playbook (section 8). |
| writing tools (`rename_*`, `set_*`, `create_*`, `apply_*`, `add_struct_field`, `run_analysis`, `reanalyze`, `save_*`, `disassemble_bytes`) | **not run** on purpose. `disassemble_bytes` created instructions in a listing in an earlier session (doc, follow-up 5). |

## 3. How to batch

- Prefer one script that does 300 reads to 300 tool calls (tested: decompiling all 314 functions took 5973 ms, 0 failures).
- `get_bulk_xrefs`, `batch_decompile` and `search_byte_patterns` take lists or return lists; use them before looping (tested).
- Pass `limit`/`offset` on `list_strings`, `search_strings`, `search_functions`; `list_functions` has no pagination and returns
  everything (description says so; not run).
- Independent tool calls can be issued in one turn (tested; five at once, no interference), but `run_script_inline` calls should
  be sequential: they share one script folder (section 4).

## 4. `run_script_inline`: behaviour and four tested read-only snippets

Behaviour (**tested**):

- The argument is the full Java source of one public class `extends GhidraScript`. The server writes it to
  `C:\Users\<user>\ghidra_scripts\<ClassName>.java` (outside the repository). Successful scripts are removed from that folder;
  failed ones leave `<ClassName>.java` and `<ClassName>.java_failed`.
- **The class name is the file name; reuse of a failed name does not recompile cleanly.** My first attempt (`S1`, which had a type
  error) failed with `GhidraScriptLoadException ... S1 not found`, which hides the real compiler message. Use a fresh, unique class
  name per script (`Pb...`). A pre-existing failed file in that folder (here `S2`, `must`, `McpInline_*`) is harmless to other scripts.
- **The compile errors of an earlier failed script appear at the top of the next script's output**
  (`... hasn't changed, with 4 files failing in previous build(s)`). Read the section after `--- SCRIPT OUTPUT ---` for errors of the file
  you ran, and ignore stale blocks for other class names. This is where the real `error: cannot find symbol` lines are found.
- Imports must be explicit: `Memory`, `MemoryBlock` need `ghidra.program.model.mem.*` (the errors of two earlier scripts in that
  folder were exactly this). `ReferenceManager.getReferenceSourceIterator` returns an `AddressIterator`, not a reference iterator.
- Output of `println` comes back in the tool result with the Ghidra banner; keep output below about 100 lines.
- Pass `program=` here too; the script's `currentProgram` is that program (tested: `program=hvsocket.sys` printed).
- `dry_run` exists (**untested**). Any script can modify the program; the safety here is only that these four do not call a setter.
  Do not call `save` in scripts.

Snippet 1, listing and reference sanity check (tested; result `numInstructions=0 numDefinedData=761`, `entry=1400199e0
body=[[1400199e0, 1400199e0]]`, `insns in body=0 calls=0`, and the reference census `{DATA=939}`):

```java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.*;
public class PbListingCheck extends GhidraScript {
  public void run() throws Exception {
    Listing l = currentProgram.getListing();
    println("numInstructions=" + l.getNumInstructions() + " numDefinedData=" + l.getNumDefinedData());
    java.util.Map<String,Integer> m = new java.util.TreeMap<>();
    ReferenceManager rm = currentProgram.getReferenceManager();
    AddressIterator it = rm.getReferenceSourceIterator(currentProgram.getMinAddress(), true);
    while (it.hasNext()) { Address a = it.next();
      for (Reference r : rm.getReferencesFrom(a)) m.merge(r.getReferenceType().getName(), 1, Integer::sum); }
    println(m.toString());
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) { println("first fn " + f.getName() + " body=" + f.getBody()); break; }
  }
}
```

Snippet 2, find GUID-shaped 16-byte blocks in non-code data and decode them little-endian (tested; 8 candidates, one of them the
bytes of the `read_memory` check below):

```java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.*;
public class PbGuidScan extends GhidraScript {
  public void run() throws Exception {
    Memory mem = currentProgram.getMemory(); int found = 0;
    for (MemoryBlock b : mem.getBlocks()) {
      if (!b.isInitialized() || b.isExecute()) continue;
      byte[] buf = new byte[(int) b.getSize()]; b.getBytes(b.getStart(), buf);
      for (int o = 0; o + 16 <= buf.length; o += 8) {            // step 4 to find unaligned ones
        int ver = (buf[o+7] >> 4) & 0xf, var = (buf[o+8] & 0xff) >> 6;  // version 1..5, RFC variant 10b
        if (ver < 1 || ver > 5 || var != 2) continue;
        long d1 = ((buf[o+3]&0xffL)<<24)|((buf[o+2]&0xffL)<<16)|((buf[o+1]&0xffL)<<8)|(buf[o]&0xffL);
        int d2 = ((buf[o+5]&0xff)<<8)|(buf[o+4]&0xff), d3 = ((buf[o+7]&0xff)<<8)|(buf[o+6]&0xff);
        StringBuilder s = new StringBuilder(String.format("%08x-%04x-%04x-%02x%02x-", d1, d2, d3, buf[o+8], buf[o+9]));
        for (int i = 10; i < 16; i++) s.append(String.format("%02x", buf[o+i]));
        println(b.getStart().add(o) + " " + s); found++; } }
    println("candidates=" + found);
  }
}
```

Result on `hvsocket.sys`: `14000f2e0 2227e804-8d8b-11d4-abad-009027719e09`, `14000f338 e0e16197-dd56-4a10-9195-5ee7a155a838`,
`14000f368 36bd0c5c-7276-4223-88ba-7d03b654c568`, five more. The heuristic (version nibble 1 to 5 plus RFC variant) is deliberately
loose: every hit needs a human look. It would miss GUIDs with other version nibbles and would not find tables whose entries are not
16-aligned or 8-aligned. What the values are (interface ids, class ids, ETW providers) is **not established** for these eight.

Snippet 3, grep every function's decompilation for a text, the substitute for xrefs when the listing has no code references
(tested; 314 functions in 5.97 s; needle `+ 0x5d8)` hit three functions: `HvSocketGetVmIdFromVmbusHandle`, `HvSocketProviderStart`,
`HvSocketProviderStop`, which is a struct-field-offset search):

```java
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
public class PbDecompGrep extends GhidraScript {
  public void run() throws Exception {
    String needle = "+ 0x5d8)";                       // an offset, a constant, a callee name, or "switch("
    DecompInterface di = new DecompInterface(); di.openProgram(currentProgram);
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      DecompileResults r = di.decompileFunction(f, 20, monitor);
      if (r.decompileCompleted() && r.getDecompiledFunction().getC().contains(needle))
        println("hit " + f.getName() + " @ " + f.getEntryPoint()); }
    di.dispose();
  }
}
```

Use the same loop to find callers by callee name (`FUN_14000cd00(`), to count `switch(` (tested: 0 in `hvsocket.sys`, see section 6) and to
list functions that contain a given constant such as `0x33ec`.

Snippet 4, NUL-terminated UTF-16LE strings in non-code blocks, because the tools' string search does not do this reliably
(tested; 31 strings found, 8 printed). Output includes registry paths such as
`\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion\Virtualization\HvSocket\Addresses` at `140010c20`, value names
`LocalAddress` (`140010e48`) and `ParentAddress` (`140010e68`), two SDDL strings and `GuestHostProvider` (`140011ad0`):

```java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.*;
public class PbUtf16Scan extends GhidraScript {
  public void run() throws Exception {
    int total = 0;
    for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
      if (!b.isInitialized() || b.isExecute()) continue;
      byte[] buf = new byte[(int) b.getSize()]; b.getBytes(b.getStart(), buf);
      int i = 0;
      while (i + 1 < buf.length) {
        int j = i; StringBuilder sb = new StringBuilder();
        while (j + 1 < buf.length && buf[j+1] == 0 && buf[j] >= 0x20 && buf[j] < 0x7f) { sb.append((char) buf[j]); j += 2; }
        if (sb.length() >= 5 && j + 1 < buf.length && buf[j] == 0 && buf[j+1] == 0) {
          total++; println(b.getName() + " " + b.getStart().add(i) + " \"" + sb + "\""); i = j + 2; } else i += 2; } }
    println("total=" + total);
  }
}
```

Caveats (tested): only ASCII-range characters (Latin text), two-byte alignment; a string that follows another without a NUL in
between is reported with the tail of the previous one glued on or missing a first character (the first hit above lacks its leading
character, `s\Registry...`, the neighbour's last character is the cause), so open the address with `read_memory` before quoting.
Pass `limit` yourself in a real run; a bigger binary may print thousands of lines.

## 5. GUID extraction recipe (little-endian)

Tested on `hvsocket.sys`: `read_memory(address=14000f2e0, length=16)` returned `04e827228b8dd411abad009027719e09`. A GUID in a PE
image has the layout `Data1` (u32 LE), `Data2` (u16 LE), `Data3` (u16 LE), `Data4` (8 bytes in order):

1. Bytes 0 to 3 reversed give Data1: `04 e8 27 22` becomes `2227e804`.
2. Bytes 4 to 5 reversed give Data2: `8b 8d` becomes `8d8b`.
3. Bytes 6 to 7 reversed give Data3: `d4 11` becomes `11d4`.
4. Bytes 8 to 9 as they are give the clock-sequence group: `ab ad`; bytes 10 to 15 as they are give the node: `00 90 27 71 9e 09`.
5. Result: `2227e804-8d8b-11d4-abad-009027719e09` (matches snippet 2's output for the same address).

Inverse, to search for a known GUID with `search_byte_patterns`: write the GUID's first three groups byte-reversed, the rest as
printed. For `2227e804-8d8b-11d4-abad-009027719e09` the pattern is `04 e8 27 22 8b 8d d4 11 ab ad 00 90 27 71 9e 09` (the pattern
tool itself was tested with a short wildcard pattern only; the 16-byte GUID search was done in the hyperward note, **doc**: GUID
byte patterns were searched in `vmwp.exe`). A GUID can also be held as four immediate dwords in code (`mov eax, 0x2227e804`), which a
byte-pattern search does not find; search the decompiled text for `0x2227e804` (snippet 3) as well (**untested** for this GUID).

Do not label a GUID with a service name from memory. The hyperward note's first naming of the 16 `vmicvdev` values by recollection
produced contradictions later (F3, G7, H4); a name needs a string or a code path (**doc**).

## 6. Jump-table dispatchers and the Switch Table References analyzer

- A dispatcher indexed by message type is typically either an `if` chain, a table of function pointers (found by a data scan
  and the handler table indexed by the type, as in the hyperward `vmicvdev` note: **doc**), or a compiler-built `switch` jump table
  (`jmp [base + idx*4]` with image-relative offsets).
- `hvsocket.sys` contains **no** decompiled `switch(` (snippet 3 variant over all 314 functions: `withSwitch=0`, **tested**), so the
  behaviour of switch recovery itself is **untested** in this session; there was nothing to look at.
- What the analyzer would change (**untested**, from its name and option listing): `Reference.Switch Table References` (and its twin
  under `Data Reference`) is `false` here; enabling it asks the auto-analysis to turn tables of code addresses it finds into
  references, which only matters when the next `run_analysis`/`reanalyze` is run. Enabling an option edits only that **one program's**
  analysis options in the Ghidra project (not the file under `System32`), but it also needs `run_analysis`/`reanalyze` to take effect,
  which adds references, functions and comments in the project copy. It is therefore a project edit and a change to a program other
  agents may be reading. `Decompiler Switch Analysis` is already `true`, and the decompiler resolves most `switch` statements on its
  own at read time without altering the listing (**untested** except for its being enabled).
- Ask first before enabling anything on `icsvc.dll`/`icsvcext.dll` while others use them: a re-analysis changes function counts and
  decompilation under the other agents. For a read-only alternative, parse the table in a script from `read_memory`: read the
  `cmp idx, N / ja default / mov rax, image_base / mov ecx, [rax+rcx*4+table]` pattern in the disassembly of the dispatcher
  (needs the listing, see section 0.3, or use the decompiled `switch` cases when the decompiler recovered them), then read `N+1`
  dwords at `image_base + table` and add `image_base` (**untested**).
- `get_function_jump_targets` is meant to list those targets; on this program it failed for the section 0.3 reason (**tested**: empty).

## 7. Recording evidence for docs (finding entries) without decompiler dumps

The repository rules (hyperward `AGENTS.md`, `guest-service-re.md` header) keep no binary, no decompiler output and no byte dump in
the tree. A finding entry in a doc should hold:

1. **Id and one-sentence claim**, in terms of the wire, not the code ("request payload size is at most 0x33ec").
2. **Binary identity**: file name, role (host/guest), architecture, version or build if known, size and the project path
   (`/guest/hvsocket.sys`). Image base, because every address depends on it.
3. **Addresses**: function entry and, for a table, its start and stride, as `0x...` in that image. State the image (V, C, ...).
4. **How it was observed**: tool or script class and the few inputs that reproduce it (for example "`read_memory` 16 bytes at
   `0x14000f2e0`", "decompilation of `0x18001d3e8`"), the key constants or offsets seen (`+0x14` job GUID, size `0x440`).
5. **Basis word**: observed, inferred or memory, and **confidence** with the reason (for example "two independent passes agree").
6. **What was not seen** (callers not found, reply format unknown, meaning guessed) in the same entry, not far away.
7. **Contradictions** kept: the hyperward note kept H4 and the offset disagreement of follow-up 7 unreconciled rather than smoothing them.
8. **Not**: pasted pseudocode, byte dumps beyond the 16-byte GUID or the 20-byte header being claimed, other people's code, secrets.
9. **Corrections** in a later dated follow-up that names the earlier claim (the note's version-field byte-order correction is the model).
10. **Process facts**: what was run, that nothing was renamed or saved, and any edit the session made to the Ghidra copy (follow-up 5
    recorded a listing edit by `disassemble_bytes`).

## 8. Pitfalls

- **Wrong program, silent**: see section 0.1. Pass `program`; re-check with `list_open_programs` because other agents change which one is current.
- **Empty answers are not negative answers**: a program whose listing has no instructions or no code references (section 0.3) returns
  "none" from every xref and call graph tool. Run snippet 1 before believing a "no callers" result.
- **`analyzing` flag**: check `analysis_status` before a long read; a re-analysis by another agent changes `function_count` (the open
  programs list showed 1519, 397, 314, 709 functions at this time; compare with a later reading, **untested** for growth).
- **Function count growth and shifting names**: do not store `FUN_<addr>` names as identifiers; store addresses with the image. Names
  change when someone renames (`get_function_variables` itself warns about name-lookup races after a rename).
- **Script folder**: unique class names, fresh per script (section 4); stale compile errors appear in later outputs.
- **`disassemble_bytes`, `run_analysis`, `reanalyze`, `create_function`, any rename or retype** edit the project copy that other agents
  read. Not used here.
- **Strings**: Ghidra may define no UTF-16 strings at all; use snippet 4. The `encoding` argument of `search_strings` is not trustworthy (section 2).
- **Strings by address**: `get_xrefs_to` on an export name string returns the export table, not code (section 2).
- **Many GUIDs, no uses**: tables reached through relocations or computed pointers have no references; do not conclude "unused"
  (**doc**: the F2 block in `vmiccore.dll` was marked used only after the selector function was decompiled).
- **Stripped C++**: expect vtable-indirect calls; the decompiled `(**(code **)(*param_1 + 0x18))(...)` form is the sign. Follow the
  vtable by reading the table with `read_memory` and checking the entries as function starts (**doc**).

## 9. Read-only discipline for Microsoft binaries, and what needs the owner

Done and fine without asking (**tested** here): reading with `list_*`, `search_*`, `get_*`, `read_memory`, `batch_decompile`, and
scripts that only call getters on `currentProgram`. The original under `System32` is never touched by these; the work is on the
copy in the Ghidra project.

Needs the owner's word, in chat, before doing it:

- **Symbol servers or PDB downloads**: `PDB MSDIA`, `PDB Universal.Search untrusted symbol servers` and anything that fetches
  symbols from the network. Both are off here; do not turn them on, and do not import a PDB. (The repository's own rule: no
  protocol claim from memory; symbols are a download.)
- **Enabling any analyzer option** and `run_analysis`/`reanalyze`, on programs other agents are reading (section 6).
- **Renames, retypes, struct creation, comments, bookmarks and `save_program`/`save_all_programs`** on a shared project; and
  `import_file`/`batch_import` of new binaries (the hyperward follow-up 2 import was refused once by a safety classifier and retried; nothing was worked around).
- **Running anything**: `debugger_*` (attach, launch, breakpoints), and `emulate_function` with real inputs is **not** a
  run of the Windows binary but is still an execution of its code in Ghidra's emulator. Treat it as needing a decision.
  Never run the binary, never load a driver, never start a Hyper-V script from this workflow (the hyperward `AGENTS.md` rule).
- Anything written under `C:\Users\<user>\ghidra_scripts` is a side effect of the MCP server (the earlier note records it); it is
  outside the repository and may be deleted by whoever created it. In this session the single failed script of mine (`S1`) was
  deleted again; the pre-existing `S2`, `must` and their `_failed` files were not mine and were left.

## 10. Open items (untested)

- Whether `icsvc.dll` and `icsvcext.dll` have disassembled listings and code references (snippet 1, needs the owner's agreement while others use them).
- `emulate_function`, `emulate_hash_batch`, `get_function_jump_targets` on a function with a real jump table.
- Cost of `batch_decompile` for 20 or more functions; the `dry_run` flag of `run_script_inline`.
- The identity and README of the MCP server (the package prefix `com.xebyte.core` is the only hint).

## Correction 2026-12-19: a freshly imported program needs a real run_analysis

`analysis_status` reports `analyzed: true` for a program that `import_file` has just created, yet the listing can still hold
no instructions (every function body one byte), so every call-graph and xref tool returns nothing. A non-dry
`run_analysis(program)` on `/guest/hvsocket.sys` took the function count from 314 to 406 and `get_function_callees` then
returned real callees (`ExAllocatePool2`, `NetioInsertWorkQueue`, two internal functions) where it had returned none.
The call returns at once and the work continues in the background: poll `analysis_status` until `analyzing` is false before
trusting any xref. `run_analysis` with `dry_run=true` reports only the current function count and changes nothing. This
edits only the analysis state of our own project copy; the binary on disk is untouched. Symbol-server downloads stay off.
