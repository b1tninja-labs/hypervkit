# What the Windows guest kernel does with the Hyper-V interface (read from ntoskrnl.exe)

Status: 2026-12-19. Read-only reverse engineering with the Ghidra MCP. Nothing was run, patched, renamed, retyped, commented or
saved; no symbol server or PDB was used. No decompiler output or binary is kept here: every fact is a summary with an address.

## 0. Identity and method (process facts)

- Binary: `C:\Windows\System32\ntoskrnl.exe` of this host, file and product version **10.0.26100.10248**, 13,151,736 bytes, x64,
  image base `0x140000000`. Every address below is in that image. Another build moves every address; re-find by the byte patterns
  and constants given, not by the address.
- Import: `import_file` with `auto_analyze=false` into `/guest/ntoskrnl.exe` (a new entry in the shared Ghidra project; that is the
  only project edit). **`run_analysis` was never run.** The program holds 31,196 functions (from `.pdata`), but the listing has no
  code references, so xref and call-graph tools are not usable (playbook section 0.3). Only the decompiler, `read_memory`,
  `search_byte_patterns` and read-only inline scripts were used. Scripts (class names `PbHv*`) did four things: scan executable
  blocks for `mov ecx/eax, 0x4000xxxx` and `call rel32` targets, map each hit to the containing `.pdata` function, decompile that
  function, and print the lines that contain `cpuid(0x4000...)`, `rdmsr(0x4000...)`, `wrmsr(0x4000...)` or `HvlInvoke...`. The
  server removes successful scripts from `C:\Users\<user>\ghidra_scripts`.
- Names: only exported names exist (`Hvl*`, `Hvi*`). Everything else is `FUN_<address>`; the role words below are mine.
- **Search limits.** The scan finds constants loaded with a 5 byte `mov`/`cmp` immediate. An MSR index that is computed, held in a
  table, or loaded in another form would be missed. "Not found" below means exactly that, not "never used".
- **Reading CPUID output.** The wrapper `HviGetHypervisorFeatures` (`0x14066c240`) stores `EAX, EBX, ECX, EDX` in that order into a
  16 byte block (checked on the machine code: `mov [rdi],eax; mov [rdi+4],ebx; mov [rdi+8],ecx; mov [rdi+0xc],edx`). The privilege
  mask is therefore the qword `EAX | EBX<<32`; "mask bit 32+n" is EBX bit n. The decompiler's own `cpuid()` pseudo-structure has
  EDX and ECX the other way round at +8/+0xc; I used the machine code where it mattered (frequency gate, signature check).
- **Bit names.** Where a bit's role is clear from the code I say so (basis "code"). A TLFS name is added in brackets and marked
  "name from memory": the TLFS copy is not in the catalogue (`docs/sources.md` S6, S10), so no bit name here is read from the
  specification.

## 1. Findings

Confidence: **H** = the code states it directly; **M** = code states the behaviour, the bit or register name is from memory;
**L** = inferred.

### 1.1 Detection (CPUID leaves 0x40000000 to 0x40000006)

| Id | Fact | Function | Evidence | Conf. | Matrix |
|---|---|---|---|---|---|
| K1 | Hypervisor present = leaf 1 ECX bit 31, **and** leaf 0x40000001 EAX is not `0x766E6258` (ASCII "Xbnv"); nothing else is checked for this test (no vendor, no `Hv#1`). Result is cached in globals. | `HviIsAnyHypervisorPresent` `0x1404aa0d0`; cached copies `0x1404abed0`, `0x14054b920`, `0x14066c590` | the four functions read leaf 1, test the sign of ECX, read leaf 0x40000001 and compare EAX with the constant | H | C01 confirmed for Windows; new fact: the "Xbnv" exclusion |
| K2 | Vendor check = leaf 0x40000000 EBX/ECX/EDX equal "Micr","osof","t Hv" (`0x7263694d`, `0x666f736f`, `0x76482074`). The max-leaf EAX is not tested here. | `HviIsHypervisorVendorMicrosoft` `0x14066c530` | machine code at `0x14066c53f` to `0x14066c564` | H | C02 confirmed |
| K3 | Interface signature `Hv#1` (`0x31237648`) is tested on leaf 0x40000001 EAX, in two places: "hypervisor present and `Hv#1`" and a leaf-1 reader. **Every other leaf reader first requires `Hv#1`; without it the getters return all zero** (privilege mask 0, recommendations 0, features 0). | `0x1404abf6c` (cached form), `0x14066c4d8` (used by `HviGetHypervisorFeatures`, leaf 2, 4, 5 readers `0x14066c1f8`, `0x14066c2d0`, `0x14066c318`, `0x14066c3b8`, `0x14066c454`, and by the hypercall page init) | machine code `cmp [rsp+0x20],0x31237648` at `0x14066c501`; `cmp eax,0x31237648` at `0x1404abf96` | H | C03 confirmed; C01-C05 effect of failure is new |
| K4 | Max leaf EAX is used as a bound before optional reads: `>= 0x40000006` before the hardware-features read; `> 0x4000000a` before a leaf 3 EDX bit 27 read that leads to Intel leaf 0x14; `> 0x40000005` before leaf 6/5 reads in a per-processor capacity function; leaf 0x4000000b read only if max `> 0x4000000a`; leaf 0x4000000c (an isolation-configuration leaf) read only if mask bit 54 is set. A smaller max leaf is not an error. | `0x1404aa040`, `0x14054dd50`, `0x14070e494`, `0x14066c3b8`, `0x14066c454`, `0x140c25144` | constants in code | H (bounds) / M (leaf 0xb, 0xc roles) | C02, C24 |
| K5 | Leaf 0x40000002 (system identity) is read once at start-up and stored (`0x140fc86a0`); the init code does not branch on it. | reader `0x14066c2d0`, caller `0x14071e7a8` | call at the end of the init chain | H | C04: the build/version value is only stored |
| K6 | Leaf 0x40000003 privilege mask (EAX, EBX) and EDX features are read by `HviGetHypervisorFeatures`. Bits tested, with the reaction, in section 1.5. | `0x140589e3c`, `0x140589c5c`, `0x140561d8c` and others | see 1.5 | H | C05, C06 |
| K7 | Leaf 0x40000004 recommendations (EAX) and the spinlock retry count (EBX) are read by `0x14066c1f8` from `0x140589e3c`. Bits tested: section 1.5. | `0x140589e3c` | | H | C21 |
| K8 | Leaf 0x40000005 (implementation limits) is read only when hardware-features (leaf 6) EAX bit 5 is set, to cap an internal per-processor count. | `0x14070e494` | bound logic around `0x40000005` | M | C22: low importance |
| K9 | Leaf 0x40000006 (hardware features) EAX: bit 8 gates an HPET-related table path (`0x14054ae54`); bit 9 **clear** is required for the Hyper-V synthetic time source (see K22); bit 5 is read by the capacity function (K8). | `0x14054ae54`, `0x140561d8c`, `0x14070e494` | | H (the bit tests) / M (names) | C23: its value matters, record it |

### 1.2 Identity, hypercall page, partition id

| Id | Fact | Function | Evidence | Conf. | Matrix |
|---|---|---|---|---|---|
| K10 | **Order on the boot processor**: (1) `HviIsAnyHypervisorPresent` stored as a flag; (2) `HvlQueryConnection(0)` (returns "no connection" `0xC0000001` while the hypercall page pointer `0x141201850` is null); (3) hypercall page init `0x140589c5c`; (4) a per-processor buffer `0x14058396c`; (5) set the "enlightenments active" byte `0x140fc7ad7 = 1`; (6) feature and recommendation decode `0x140589e3c`; (7) reference TSC page `0x14058a358`; (8) per-processor SynIC/VP-assist setup `0x140582b04`; (9) leaf 0x40000002 read. | `0x14071e7a8` (called from `0x140b6c9e0`, early kernel initialisation for processor 0) | direct reading of the sequence | H | new row: ordering |
| K11 | **Guest OS id MSR `0x40000000` is written first**, a 64 bit value built as: bits 15:0 = the low 16 bits of `NtBuildNumber` (26100 = `0x65F4` on this build), bits 23:16 = one kernel global byte (`0x140fc4661`, value not resolved; zero in the image), bits 31:24 = 0, bits 47:32 = `0x040A`, bits 63:48 = `0x0001`. In the TLFS Microsoft layout from memory (build 15:0, service 23:16, minor 31:24, major 39:32, os id 47:40, vendor 62:48) this reads: vendor 1 (Microsoft), os id 4 (NT), major 10, minor 0. So the value is `0x0001_040A_00BB_BBBB` with BBBB the build. | `0x140589c5c` | immediate `0x1040a00000000` ORed into the build bits before `wrmsr(0x40000000, ...)` | H (value), M (field names) | **M01: Windows writes it; format now known** |
| K12 | **Hypercall MSR `0x40000001`**: read, then written with bit 0 = enable (`|1`), bits 63:12 = page frame, bits 11:1 preserved from the value read. Guest (privilege mask bit 44 clear): the frame is the physical address of a page the kernel owns. Mask bit 44 set (the root partition, "CpuManagement" from memory): the frame already in the MSR is mapped instead and the kernel supplies no page. The write happens **after** the guest OS id write and only if mask bit 5 (EAX bit 5, "AccessHypercallMsrs" from memory) is set. | `0x140589c5c` | `rdmsr`, `|1`, frame merge, `wrmsr` | H (flow), M (names) | M02: bit 0 = enable confirmed (the matrix notes it as unrecorded) |
| K13 | **Lock bit**: if leaf 3 EDX bit 18 ("HypercallMsrLockAvailable" from memory) is set, the kernel reads `0x40000001` and, if bit 1 is clear, writes it back with `|2`. | `0x140589e3c` | `rdmsr(0x40000001)`, test bit 1, `wrmsr(... | 2)` | H | M02: bit 1 = lock; the platform must accept the write; the value `misc 0x60030` of the matrix has bit 18 set, so this write happens |
| K14 | **Calling convention of a hypercall**: the kernel calls through the stored page pointer `0x141201858` with RCX = control word, RDX = input GPA (or the fast operand), R8 = output GPA. Fast form: bit 16 of the code; rep and variable header sizes in the same control word. An XMM-extended fast form (`HvlInvokeFastExtendedHypercall`) exists and is gated by EDX bit 4 ("hypercall input via XMM" from memory). | `HvlInvokeHypercall` `0x140219e70`, `HvlInvokeFastExtendedHypercall` `0x140219920` | indirect call through the global | H | H rows: the monitor must serve the page ABI the Linux guest also uses |
| K15 | **Missing hypercall MSR privilege or non-`Hv#1`**: the page init returns status `0xC0351000` (`mov eax,0xC0351000` at `0x140589df0`; I read it as "hypervisor not present" from memory). The caller `0x14071e7a8` treats exactly that status as success and **stops**: the "enlightenments active" byte is not set and none of steps (4) to (9) run. The kernel then behaves as if no hypervisor interface existed. Any other negative status is returned as an error. | `0x14071e7a8` | branch on `0xC0351000` | H | new: C12 is mandatory for any enlightenment, but not for booting |
| K16 | **Partition id**: if EBX bit 1 (mask bit 33, "AccessPartitionId" from memory) is set, the kernel issues hypercall `0x0046` (slow form, output page) during feature decode. | `0x140589e3c` | `HvlInvokeHypercall(0x46,0,...)` | H | H rows: new row for code 0x46 |
| K17 | Re-initialisation path (called with the value 1 on a non-root processor when the "active" byte is clear): a negative status from the page init or the TSC page init stops the kernel with stop code `0x20001`. Not seen on first boot. | `0x14058156c` | `KeBugCheckEx(0x20001, ...)` | M | new: an error in K12 or K21 after a resume is fatal, on first boot it is not |

### 1.3 Time: reference counter, reference TSC page, frequency, timers

| Id | Fact | Function | Evidence | Conf. | Matrix |
|---|---|---|---|---|---|
| K18 | **Reference counter MSR `0x40000020`** (read-only, 100 ns units) is the baseline time source: read by the performance counter, interrupt-time and time-of-day paths, and registered as a HAL time source of **10,000,000 Hz, 64 bit** (frequency constant `10000000` in the registration block). | `KeQueryPerformanceCounter` `0x14036eed0`, `0x1402dc420`, `0x14036b310`, `0x1402838c0`, `0x140283888`, `0x140369640`; registration `0x14055f950` | `rdmsr(0x40000020)`; constant 10000000 | H | **M06: index confirmed (was "observed in winhvr.sys"); C08** |
| K19 | The Hyper-V time source and synthetic timers are used only if leaf 3 EAX bits 1, 2 and 3 are all set (`EAX & 0xE == 0xE`; "PartitionReferenceCounter, SynicRegs, SyntheticTimerRegs" from memory) and leaf 6 EAX bit 9 is clear. Otherwise the HAL uses its ordinary timers. | `0x140561d8c` case 3 | `(EAX & 0xe) == 0xe`, then leaf 6 test | H | C08-C10; C23 (leaf 6 value matters) |
| K20 | **Reference TSC MSR `0x40000021`**: the kernel reads it, ORs bit 0 (enable), and writes it with bits 63:12 = the physical address of one kernel page (guest) or keeps the existing frame and maps it (root). It is enabled only if EAX bit 1 **and** EAX bit 9 are both set (`(EAX & 0x202) == 0x202`; bit 9 = "AccessPartitionReferenceTsc" from memory). Otherwise the kernel keeps using the MSR of K18. | enable `0x14058a358`, flag set in `0x140589e3c` | `(uVar4 & 0x202) != 0x202` test; MSR index `0x40000021` reached through the register id `0x90017` mapped in `0x1404d9840` / `0x140369740` | H | **M07: index and enable bit confirmed; C14** |
| K21 | **Reference TSC page layout and formula** as the kernel reads it (offsets in bytes): `+0x00` u32 sequence; `+0x08` u64 scale; `+0x10` u64 offset. Read loop: read sequence; **if it is 0, read MSR `0x40000020` instead** (page not valid); else read the TSC (`rdtsc`, or `rdtscp` when a flag byte in the shared user data page `0xFFFFF78000000294` is set), compute `time = high64(scale * tsc) + offset` (the high 64 bits of the 128 bit product), re-read the sequence and repeat if it changed. Result is in the same 100 ns units. | `0x1402838c0`, `0x140369640`, inlined in `KeQueryPerformanceCounter` | `*(page)==0` fallback; `*(u64*)(page+8)` multiplier; `*(u64*)(page+0x10)` addend; sequence compare after | H (layout, formula), M (that `+0x04` is reserved, not read) | **M07: layout and formula now known** |
| K22 | **Frequency MSRs**: TSC frequency `0x40000022` and APIC frequency `0x40000023` are read only if leaf 3 **EDX bit 8** is set (machine code `bt edx,8`); otherwise both readers return 0. The privilege mask bit 11 is not tested in these readers. Their consumers are reached through function pointers, so what the kernel does with a zero (calibrate) was not traced. | readers `0x14054b6a0` (TSC), `0x14054b670` (APIC); gate `0x14054b814` | `0f ba e2 08` | H (gate, indices), L (fallback) | **M08, M09, C16: indices confirmed; the gate is EDX bit 8, not only the privilege bit** |
| K23 | **Synthetic timer 0 with message delivery on SINT3**, no direct mode. Set-up: SIMP `0x40000083` is read; if bit 0 is clear it is written with the kernel's per-processor 4 KB page frame and bit 0 set; SINT3 `0x40000093` is written with the interrupt vector in bits 7:0 only (not masked, no AutoEOI bit); STIMER0_CONFIG `0x400000B0` is written `0x00030008` (bit 3 and bits 19:16 = 3: in the TLFS layout from memory "AutoEnable" and "SINTx = 3"; periodic = bit 1, enable = bit 0, direct mode = bit 12 and vector bits 11:4 are **not** used). A timer is armed by writing STIMER0_COUNT `0x400000B1` with an **absolute** reference-time value (current MSR/TSC page time + delta); periodic mode only toggles bit 1 of the config. Stopping clears bit 0 of the config. | `0x14055fbe0` (set-up), `0x1403695a0` (arm), `0x1404c2cb0` (stop), `0x14055fac0` (allocates the per-processor SIMP page) | immediates `0x40000083`, `0x40000093`, `0x400000b0`, `0x400000b1`, `0x30008` | H (values), M (field names) | **M20 and C10: indices confirmed; direct mode is not used by this kernel**; no `DirectSyntheticTimers` bit (leaf 3 EDX bit 19) test was found |
| K24 | **Timer expiry message handling**: the kernel reads the SINT3 message slot at SIMP `+0x300` (256 byte slots), clears the message type word at slot `+0`, and, if bit 0 of the flags byte at slot `+5` ("message pending") is set, writes EOM `0x40000084 = 0`. | `0x1402da870` | `wrmsr(0x40000084,0)` under the pending test | H | **M18 confirmed (EOM index and use); M19 (SINT3), M17 (SIMP)** |
| K25 | SCONTROL `0x40000080`, SVERSION `0x40000081`, SIEFP `0x40000082` and TPR `0x40000072` were **not found** in this kernel (no immediate and no id mapping for them in the register-id switch). So the kernel itself does not write SCONTROL; whether the SynIC must be enabled by the platform for the timer message to arrive is open. | | byte-pattern searches `B9 80/82/72 00 00 40` returned nothing | M | **M14, M15, M16, M12: no Windows-kernel use seen; do not assume they are exercised by ntoskrnl** (vmbus.sys is a separate question) |

### 1.4 APIC, idle, reset, other MSRs the kernel touches

| Id | Fact | Function | Evidence | Conf. | Matrix |
|---|---|---|---|---|---|
| K26 | **VP assist page MSR `0x40000073`**: enabled by writing the page frame with bit 0 set, when mask EAX bit 4 ("AccessIntrCtrlRegs" from memory) is set. Per processor, from the processor set-up. What the kernel does with the page's contents (a lazy-EOI word) was not established: `HvlPerformEndOfInterrupt` clears bit 21 of a per-processor word and, if it was set, calls a helper that writes MSR `0x400000C2`; that word is not shown to be in the assist page. | `0x1404d8b6c`, `0x140582b04`, `0x14071ec84` (disable: write back with bit 0 cleared) | `wrmsr` through register id `0x90013` -> `0x40000073`, `|1` | H (index, bit 0), M (EOI semantics) | **M13 index confirmed, bit 0 = enable; C11** |
| K27 | **EOI MSR `0x40000070`** is written with 0; **ICR MSR `0x40000071`** is written with `(high dword << 32) | low dword` (destination in the high half). TPR `0x40000072` not found. They are used by the "enlightened APIC" operation set, which the kernel selects by leaf 4 EAX bit 3 (flag set in `0x140589e3c`) and the x2APIC state (leaf 1 ECX bit 21, `IA32_APIC_BASE` bit 10; `0x140557ca8`). | `0x1406b5350` (EOI), `0x140434530` (ICR), selection `0x140557ca8`, `0x140561d8c` | immediates | H (indices, operands), L (selection logic) | **M10, M11 confirmed; M12 not seen** |
| K28 | **Guest idle MSR `0x400000F0`**: read to enter the idle state (instead of `HalProcessorIdle`) when the caller asks for it; the capability flag is set when leaf 3 EDX bit 5 ("virtual guest idle state" from memory) is set. | `0x1404b8f90`, flag in `0x140589e3c` | `rdmsr(0x400000f0)` | H (index, read), M (gate) | **M21 index confirmed; C15** |
| K29 | **Reset MSR `0x40000003`** is written with 1 in the restart path, after the keyboard-controller and CMOS reset attempts, only if a global flag (`0x140fc25f1`) is set; the flag's source (probably leaf 4 EAX bit 4, "use MSR for reset") was not traced. | `0x140545ca4` | `wrmsr(0x40000003,1)` | H (index, value), L (flag source) | **M04: index confirmed (was from memory)** |
| K30 | **VP index MSR `0x40000002`** is read on every processor during processor set-up (register id `0x90003`); it is split into `(index >> 6, index & 0x3f)` and stored in a per-processor table; if the value differs from the kernel's own processor number a "VP index equals processor index" flag is cleared. A group number above 15 clears a feature flag. | `0x1404d8b6c` | `FUN_140369740(0x90003,...)` | H | **M03: index confirmed; Windows reads it on every vCPU, so VP 1 must read 1** (matrix says unrecorded) |
| K31 | **NPIEP configuration MSR `0x40000040`** is written `0xF` if leaf 3 EDX bit 12 is set (qword1 bit 44 of the feature block; "Npiep1Available" from memory). Not related to boot success. | `0x140b6c9e0` | `wrmsr(0x40000040,0xf)` | M | new row (M22) |
| K32 | MSR range `0x40000100` to `0x40000105`: written by the failure-reporting path (P0 to P4 and a control register) through register ids `0x210` to `0x215`; `0x40000116` through id `0x270`. Only touched on that path. | `0x1404d9840`, `0x140580e24` | immediates and id switch | H (indices), L (purpose) | M22: add the range |
| K33 | MSRs touched but **not identified**: `0x40000030`/`0x40000031` (read low dword, write back, `0x140541314`), `0x40000074` (written with a context page address and a byte, `0x14054c4f8`), `0x40000110` (0/2, `0x140561030`, `0x140561050`), `0x40000111` (`0x140426c40`), `0x40000112` (`0x14054bd54`; 100000000 ticks watchdog-style check), `0x400000C2` (written `0xFFFFFFFE` and in many switch paths). The first group is tied to a hypervisor timer registration gated by leaf 3 EDX bit 22 and mask bits 3 and 44 (`0x140560f10`, root-side). | | immediates | L | M22: list as unidentified; none is read in the guest init chain of K10 |
| K34 | MSRs **not found** at all in this kernel: `0x40000010` (VP runtime), `0x40000081`, `0x40000082`, `0x40000072`. | | pattern searches | M | **M05: no use seen** |

### 1.5 Bits tested in the feature and recommendation decode (`0x140589e3c`, `0x140589c5c`)

Effects are on kernel-internal flag words (`0x140fc7ad0`, `0x140fc7af8`, `0x140fc7b18`); I give the effect, not the flag names.

| Source | Bit | Kernel reaction | Basis |
|---|---|---|---|
| Leaf 3 EAX | 1 and 9 together | reference TSC page enabled (K20) | code |
| Leaf 3 EAX | 1, 2, 3 together | Hyper-V reference counter and synthetic timer used (K19) | code |
| Leaf 3 EAX | 2 | per-processor SynIC page set-up flag | code |
| Leaf 3 EAX | 4 | VP assist page enabled (K26) | code |
| Leaf 3 EAX | 5 | hypercall page set up; required by K12 | code |
| Leaf 3 EBX | 0 (mask 32) | root-side flag; no guest effect | code |
| Leaf 3 EBX | 1 (mask 33) | hypercall `0x46` (K16) | code |
| Leaf 3 EBX | 8 (mask 40), 12 (mask 44), 16 (mask 48), 21 (mask 53), 22 (mask 54) | 8: a flag; 12: root partition path; 16 and 21: flags; 22: leaf `0x4000000C` read | code |
| Leaf 3 EDX | 4 | XMM-extended hypercalls allowed (K14) | code |
| Leaf 3 EDX | 5 | guest idle capability (K28) | code |
| Leaf 3 EDX | 8 | frequency MSRs readable (K22) | code (machine code) |
| Leaf 3 EDX | 10, 14, 28 | flags (14 clear sets a flag; 28 together with 4 sets a flag used by a fast-extended flush call) | code |
| Leaf 3 EDX | 12 | NPIEP configuration write (K31) | code |
| Leaf 3 EDX | 18 | hypercall MSR lock (K13) | code |
| Leaf 3 EDX | 19 | **not tested** (no direct-mode timer use) | absence |
| Leaf 4 EAX | 0 | flag set `0x800007`-class: hypercall for address-space switch, local and remote flush | code |
| Leaf 4 EAX | 1 | flag set `0x800006`-class (checked only if bit 0 is clear) | code |
| Leaf 4 EAX | 2 | remote flush by hypercall if bit 17 is set or the processor class test passes | code |
| Leaf 4 EAX | 3 | enlightened APIC operation set (EOI/ICR MSRs) | code |
| Leaf 4 EAX | 5 | relaxed timing flag | code |
| Leaf 4 EAX | 8 | queried by the APIC mode selection (`0x140561d8c` case 6) | code |
| Leaf 4 EAX | 9 | "deprecate AutoEOI": if set, SINT registers the kernel programs are written without the AutoEOI bit 17 | code |
| Leaf 4 EAX | 10, 11, 12, 13, 15, 16, 17, 18, 20, 23 | each sets one internal flag (cluster-IPI style, extended processor masks, and others); no stop on absence | code |
| Leaf 4 EBX | > 0 (as a signed value) | spinlock notification enabled; mask for the retry counter built from it | code |

## 2. Mandatory versus optional (what the kernel does when something is missing)

The kernel never stops because a bit is missing on first boot. The cascade is:

1. **Leaf 1 ECX bit 31 clear, or leaf 0x40000001 EAX is "Xbnv"**: "no hypervisor"; stock hardware paths.
2. **Interface signature not `Hv#1`** (K3): every feature getter returns zero; the hypercall page init returns the "not present"
   status; the kernel runs without any enlightenment (K15). The vendor string is tested in a separate helper and is not what
   gates the init chain.
3. **`Hv#1` but leaf 3 EAX bit 5 clear** (no hypercall MSRs): same as 2 (K12, K15). So **EAX bit 5 is the one mandatory
   privilege bit for any Hyper-V enlightenment**; without it there is no hypercall page and `HvlQueryConnection` keeps failing.
4. **Everything else is optional and selects a code path** (section 1.5): without bits 1+2+3 the HAL uses PIT/HPET/APIC timers;
   without bit 9 the MSR counter is used for time; without EAX bit 4 the APIC is the architectural one; without EDX bit 8 the
   frequency MSRs are not read; without recommendations the architectural TLB flush and IPI are used.
5. **A negative status after the hypercall page and TSC page were requested** (page cannot be mapped, MSR write fails) is returned
   as an error on first boot and is fatal on the re-initialisation path (stop code `0x20001`, K17).

Consequence for `hvworker`: the minimum for a Windows guest to enable its hypervisor code is `Hv#1` + leaf 3 EAX bit 5. To give
Windows the Hyper-V time path it additionally needs EAX bits 1, 2, 3 (and a valid hardware-features leaf 6 with bit 9 clear). The
reference TSC page needs bits 1 and 9. A guest that gets only the minimum boots, but with the generic timers.

## 3. Hypercalls issued

Control-word low 16 bits are the call code; bit 16 is the fast flag (`0x1xxxx` = fast form). Names in brackets are from memory.

**In the guest initialisation chain (K10), the only calls found are:**

| Code | Form | When | Gate | Function |
|---|---|---|---|---|
| `0x0046` | slow, output page | during feature decode [GetPartitionId] | leaf 3 EBX bit 1 | `0x140589e3c` |
| `0x8001` | slow, output page 8 bytes, input 0 | during feature decode, **unconditionally** after the page is up [extended-hypercall capability query] | none | `0x14058a468` called from `0x140589e3c` |

If the platform answers `0x8001` with an error status (for example "invalid hypercall code"), the capability mask stays 0 and
the kernel goes on; nothing in the chain treats that as fatal. The matrix row H09 already describes `0x0002` as the answer.

**Called later, only when the matching recommendation or flag is set** (none is expected with recommendations `0x228`, which have
none of bits 0, 1, 2, 10, 11):

| Code | Where | Gate |
|---|---|---|
| `0x10001` | `0x1403cdc00` | recommendation bit 0 [SwitchVirtualAddressSpace, fast] |
| `0x0002` slow and `0x10002` fast-extended | `0x14043c474`, `0x1402c9630` | bits 1 and 2; the extended form needs the EDX bit 4 and 28 flags [FlushVirtualAddressSpace] |
| `0x10008` | `0x140215be0`, called in the processor release loop of `0x140b6c9e0` | leaf 4 EBX > 0 [NotifyLongSpinWait, fast] |
| `0x1000a` | `0x1403cbe6c` | an "enlightenments active" test and a flag; two operands (vector, mask) like a cluster IPI; **the function is `HvlInvokeHypervisorDebugger` by its PDB name (from decompile, `docs/windows-hypercalls-ghidra-2026-12-20.md` section 4), so the code identity is established as the debugger-invoke call; the TLFS name of the code is unconfirmed, from memory** |

**Root-partition operations** (many codes, for example `0x6c`, `0x6f`, `0x76`, `0x78`, `0x79`, `0x7a`, `0x7b`, `0x7d`, `0x82`,
`0x84`, `0x86`, `0x87`, `0x8e`, `0x97`, `0x99`, `0x9b`, `0x9c`, `0xaa`, `0x101`, `0x104`, `0x8004`, `0x8005`, `0x100a0`-class
fast-extended codes): they sit in `Hvl*` partition-management routines (`HvlLpReadMultipleMsr`, `HvlLpWriteMultipleMsr`,
`HvlMapDmaRanges`, `HvlQueryNumaDistance`, ...) used when mask bit 44 is set. Not part of a guest boot. `0x8005` is also called from
a per-processor routine (`0x140583a98`) when a per-processor structure exists; I did not establish its gate for a guest.

`HvCallPostMessage (0x5c)` and `HvCallSignalEvent (0x5d)` do **not** appear in the kernel: they belong to `vmbus.sys` (see
`docs/ghidra-vmbus-guest-findings.md`). Expect only `0x46` and `0x8001` from ntoskrnl itself.

## 4. Matrix rows to change

The matrix `docs/enlightenment-matrix.md` is not edited here. Suggested changes, from this build only:

- **C01, C02, C03**: Windows column "unconfirmed" becomes "confirmed (ntoskrnl 10.0.26100.10248)": leaf 1 ECX bit 31, vendor
  "Microsoft Hv", signature `Hv#1`. Add: leaf 0x40000001 EAX `0x766E6258` is rejected as "not present"; **a signature other than
  `Hv#1` zeroes every feature getter**.
- **C04**: Windows reads leaf 0x40000002 once and stores it; no decision depends on it.
- **C05, C06**: replace "Windows: unconfirmed" with the bit table of section 1.5. Leaf 3 EBX is used (bit 1: `0x46`); it is not
  merely "recorded". EDX bit 8 (frequency), 18 (lock), 4, 5, 12 are read; EDX bit 19 (direct mode) is not.
- **C07, C10, C12, C14, C15, C16**: the privilege bits Windows tests are leaf 3 EAX bits 1, 2, 3, 4, 5, 9 (K19, K20, K26, K12).
  Bits 0 (VP runtime), 6 (VP index), 8 and 10 are not tested directly by the init code; VP index MSR is read on every processor (K30).
  C14 needs bits 1 and 9 together.
- **C18**: Windows uses leaf 4 EAX bits 0, 1, 2, 10, 11 and leaf 4 EBX only as an optimisation; none is mandatory (K7, section 3).
- **C21**: bit 3 = APIC MSRs, bit 5 = relaxed timing, bit 9 = deprecate AutoEOI are the **kernel's behaviour**, not just memory
  (K27, 1.5); bit 8 is also queried.
- **C22**: leaf 5 is used only via leaf 6 bit 5; low importance. **C23**: leaf 6 EAX bit 9 clear is **required** for the Hyper-V
  time source; its value must be recorded.
- **C29**: not answered here (the TSC-deadline and invariance CPUID bits are architectural and outside the Hv leaves; not searched).
- **M01**: Windows writes it first; format `0x0001_040A_00BB_BBBB` (K11).
- **M02**: bit 0 = enable and bit 1 = lock are confirmed; Windows ORs the lock bit when leaf 3 EDX bit 18 is set (K12, K13).
- **M03**: Windows reads it on every vCPU; VP 1 must read 1 (K30). **M04**: index `0x40000003` confirmed, written 1 on restart
  (K29). **M05**: not used (K34).
- **M06**: index `0x40000020` confirmed, plus the 10 MHz time-source registration. **M07**: index `0x40000021` confirmed, enable
  bit 0, layout `+0 sequence, +8 scale, +0x10 offset`, formula `high64(scale*tsc)+offset`, sequence 0 = fall back to M06.
  **M08, M09**: `0x40000022` and `0x40000023` confirmed, gated by leaf 3 EDX bit 8.
- **M10, M11**: `0x40000070` (EOI, write 0) and `0x40000071` (ICR) confirmed. **M12** (`0x40000072`) not seen. **M13** confirmed
  (`0x40000073`, bit 0 enable).
- **M14, M15, M16**: not seen in ntoskrnl. **M17** (SIMP, `0x40000083`) confirmed with a 4 KB page per vCPU. **M18** (EOM) confirmed,
  written 0 after a timer message with the "pending" flag. **M19**: SINT3 (`0x40000093`) used for the timer; SINT0 and SINT4 are
  root-side.
- **M20**: indices `0x400000B0`/`0x400000B1` confirmed; the kernel's configuration is `0x00030008` (auto-enable, SINT 3, **no
  direct mode**), count is absolute reference time. The roadmap row `hv.stimer` should model message-mode timers on SINT3 first.
- **M21**: `0x400000F0` confirmed (a read enters idle).
- **M22**: add `0x40000040` (NPIEP config), the range `0x40000100`-`0x40000105` and `0x40000116` (failure-reporting registers), and
  list `0x40000030/31`, `0x40000074`, `0x40000110-112`, `0x400000C2` as touched but unidentified (K32 to K34).
- **H rows**: add `0x0046` (GetPartitionId) and `0x8001` (extended capability query) as the two calls ntoskrnl makes during guest
  initialisation; the conditional fast calls of section 3 as "only on recommendation bits".
- **Gap G3** (reference TSC page not offered): Windows works without it; it uses M06. **Gap G4** (timers untested): the Windows
  path is message mode on SINT3, so SIMP, SINT3 and EOM must work together with STIMER0.

## 5. Open items

- Whether the SynIC must be enabled with SCONTROL by someone else for the timer message to arrive (K25): ntoskrnl does not write it.
- What Windows does with a zero frequency (K22): the consumers of the readers `0x14054b6a0`/`0x14054b670` are called through a
  pointer table; not traced.
- The source of the reset-MSR flag `0x140fc25f1` (K29), the service-version byte at `0x140fc4661` (K11), the gate of `0x8005` for a
  guest (section 3), the identity of code `0x1000a`, and the MSRs of K33.
- The TLFS names in brackets are from memory; to be checked against the TLFS 6.0b copy (`docs/sources.md` S10).
- Another Windows build can differ. Re-run the constant scans on the guest's own `ntoskrnl.exe` before relying on an address.
