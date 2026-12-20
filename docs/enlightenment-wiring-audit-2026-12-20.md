# Enlightenment wiring audit: what hvworker does at each call site for the 64 rows of the matrix (2026-12-20)

Read-only audit of `docs/enlightenment-matrix.md` (64 rows: C01 to C29, M01 to M22, H01 to H13) against the code at HEAD cab3d04. Nothing was run, no partition was started, nothing was downloaded, no source was edited. The only file written is this one. Other agents' uncommitted edits were present (`vm/config.rs`, `vm/offers.rs`, `hvworker-vmbus/src/ring.rs`); none touches a file cited here for its enlightenment behaviour (`config.rs` was read only for where `dialect` is used).

Tags: **[read]** confirmed by reading the code named; **[matrix]** taken from the matrix or the ntoskrnl reading (`docs/ghidra-ntoskrnl-hv-findings.md`, K-numbers) without re-deriving; **[hdr]** read raw in the SDK header `WinHvPlatformDefs.h` 10.0.26100.0 on this host (`docs/sources.md` S9); **unconfirmed** a guess or a fact no source here states.

## 1. What the call sites really are (all [read])

1. **Partition setup** (`crates/hvworker-vm/src/vm/handle.rs:192-220`) sets, in this order: `ProcessorCount`, `LocalApicEmulationMode`=1, optionally `CpuidResultList2` (only when `cpus >= 2`, only leaf 1 and 0x80000008, from `hvworker_hv::cpuid::topology_overrides`), `SyntheticProcessorFeaturesBanks`=`SYNTHETIC_MASK` (const 0x0040_05ff, `vm.rs:65`), `ExtendedVmExits`=`EXITS` (const 0x422, bits 1, 5, 10), the MSR action list (`msr::action_entries()`), and the `X64MsrExitBitmap` catch-all (`UnhandledMsrs`). Nothing else: no `CpuidExitList`, no `ProcessorClockFrequency` (0x1007), `InterruptClockFrequency` (0x1008) or `ReferenceTime` (0x100B) property, no `UnimplementedMsrAction`.
2. **No CPUID exit is requested.** `EXITS` has bit 0 (`X64CpuidExit`) clear; `hvworker-sys` has no CPUID exit-reason constant (`run.rs:69-77` lists I/O, halt, hypercall, memory access, canceled; `msr.rs:23` the MSR one) and `vm/exits.rs::handle_exit` has no CPUID arm; an unknown reason falls to `_ => Step::End(Ending::Unhandled(..))`. So **every CPUID leaf, Hyper-V or not, is WHP's answer, plus the two `CpuidResultList2` overrides.** `hvworker_hv::cpuid::minimal_leaf` has no caller outside tests (grep of `crates/`: only `hvworker-hv/tests/hardening*.rs`).
3. **MSR exits** reach `Monitor::msr_exit` (`exits.rs:285-310`) only for the three table MSRs (`msr.rs::RULES`: 0xC0010140, 0xC001001F, 0xC0010015) and, via `UnhandledMsrs`, for any MSR WHP does not implement. The table has **no Hyper-V synthetic MSR**. An unlisted access gets `#GP(0)` (default policy `fault`) or read-0/write-ignored (`--unknown-msr read-zero-write-ignore`), counted in the report. Which synthetic MSRs WHP serves itself and which it passes on as unhandled is **unconfirmed** beyond the matrix's inference from recorded Linux runs (no 0x4000_00xx line in any report).
4. **Hypercall exits** (bit 5) reach `HypercallHandler::handle` (`hypercall.rs:75-125`): 0x5C (slow: delivered to the VMBus host; fast: success with no effect) and 0x5D (fast and slow: `Effect::SignalEvent`) are implemented; **every other code, whatever its form, gets RAX = 0x0002 and one log line** (first 16). RAX and RIP are written by `hypercall_exit` (`exits.rs:352-358`); no output page is written for a refusal.
5. **The dialect does not reach any of this.** `VmConfig::dialect` is read in `config.rs` (offer, storage, network and IC profiles, `ic_engine`, flag validation) and `monitor.rs:219`; **never in `handle.rs`**. `SYNTHETIC_MASK`, `EXITS`, the MSR table and the hypercall handler are constants. So for every row below "depends on the dialect" is **no, today**; the answer to the Windows question is the same as for Linux. Any closing change must therefore add the dialect dependence (see section 5).
6. **WHP facts available.** The `primarysource` `msdocs` catalogue has no WHP document: `msdocs_search` for `WHvRunVpExitReasonX64MsrAccess` and for `WHV_X64_CPUID_ACCESS_CONTEXT WHvRunVpExitReasonX64Cpuid` returned "no matches", and `msdocs_info` lists no `whp` family document (searched 2026-12-20). So the WHP statements are **header-level only [hdr]**, and the behaviour statements (what WHP serves) are **unconfirmed** unless a recorded run says so. Header facts: `WHvRunVpExitReasonX64MsrAccess` = 0x1000, `X64Cpuid` = 0x1001 (:2821-2822); `WHV_X64_MSR_ACCESS_CONTEXT` is `AccessInfo`, `MsrNumber`, `Rax`, `Rdx` (24 bytes, :3000-3009), so the VMM answers by writing RAX/RDX and RIP itself; `WHV_X64_CPUID_ACCESS_CONTEXT` is `Rax, Rcx, Rdx, Rbx` plus the four `DefaultResult*` values (64 bytes, :3014-3027), so a VMM that takes CPUID exits sees WHP's default answer and may replace it; CPUID exits need `ExtendedVmExits.X64CpuidExit` and `CpuidExitList` (0x1003, :2226) and CPUID values can be replaced without exits through `CpuidResultList` (0x1004) or `CpuidResultList2` (0x100D); `WHV_X64_MSR_EXIT_BITMAP` has `UnhandledMsrs`, `TscMsrWrite`, `TscMsrRead`, `ApicBaseMsrWrite`, `MiscEnableMsrRead`, `McUpdatePatchLevelMsrRead` (:2326-2344); `WHV_MSR_ACTION` is ArchitectureDefault / IgnoreWriteReadZero / Exit (:2671 ff); the synthetic feature bits include `AccessPartitionReferenceTsc` and, on AMD64, `AccessGuestIdleReg` and `AccessFrequencyRegs` (:1939-1951); the partition properties `ProcessorClockFrequency` 0x1007, `InterruptClockFrequency` 0x1008, `ReferenceTime` 0x100B exist (:2231-2237). **Not in the header and unconfirmed:** whether `CpuidResultList2` may override the 0x4000_00xx leaves; whether an MSR in the action list may be a synthetic one; which Hyper-V MSRs WHP serves versus passes as unhandled; what values WHP returns for the frequency MSRs and the TSC page once their bits are set; whether WHP delivers the SINT3 timer message when the guest never writes SCONTROL (the Windows kernel was not seen to, K25).

## 2. Row status

Vocabulary: **answered (WHP)** the platform serves it and hvworker only set a mask bit; **answered (monitor)** hvworker code answers; **refused** an error status or `#GP` is the answer; **stubbed** success with no effect; **not wired** nothing in hvworker offers it and WHP is told it is absent, or an hvworker model exists but is not installed; **not reachable** no exit can bring it to the monitor today.

Counts (re-derived here from the matrix's "hvworker today" column, which this audit agrees with after reading the call sites): **answered 42** (35 WHP, 7 monitor), **refused 7** (all hypercalls), **stubbed 1** (H02), **not wired 14** (10 not offered, 4 unmodelled), total 64. Of the 14 not-wired rows, the ones **not reachable** from a Windows boot because the kernel gates them on a bit hvworker leaves clear are C14, C16, C17, C18, C19 (partly), C20, M04, M07, M08, M09 and, while EBX bit 1 stays unrecorded, H11.

### 2.1 CPUID (C01 to C29)

"Win needs" is from the ntoskrnl reading [matrix]. "Gap" is what stops that need being met, if anything.

| Row | Call site today [read] | Dialect-dependent today | Windows needs [matrix] | Gap |
|---|---|---|---|---|
| C01 leaf 1 ECX bit 31 | WHP (mask bit 0). No exit | no | required; also leaf 0x40000001 EAX must not be "Xbnv" | none. Value for the current mask not re-recorded, but Linux saw "Hypervisor detected" |
| C02 0x40000000 vendor, max leaf | WHP (mask bit 1). `minimal_leaf` not installed | no | vendor "Microsoft Hv" tested in a helper, max leaf only bounds optional reads | none for boot. Raw value for the 0x4005ff mask unrecorded |
| C03 0x40000001 `Hv#1` | WHP | no | **required**: any other signature turns off every enlightenment | none (read as `Hv#1` in `feas.synic`, mask 0x183) |
| C04 0x40000002 identity | WHP | no | read and stored, not branched on | none; value unrecorded |
| C05 0x40000003 EAX/EBX privileges | WHP from mask. EAX predicted 0x47f and seen 0x47f | no | **EAX bit 5 mandatory**; bits 1,2,3 for the time path; 4 for the VP assist page; 9 for the TSC page; EBX bit 1 gates hypercall 0x46 | EAX meets the minimum and the time path. **EBX never recorded** |
| C06 leaf 3 EDX | WHP; seen 0x60030 (bits 4,5,17,18) | no | bits 4, 5, 8, 12, 18 read; bit 8 gates the frequency MSRs; bit 19 not tested | bit 8 clear (frequency MSRs invisible to Windows, see C16) |
| C07 VpRunTime | WHP | no | not used | none |
| C08 RefCounter | WHP (mask bit 3) | no | needed for the time path (K19) | none |
| C09 SynIC | WHP (mask bit 4); needs APIC emulation on, which is | no | bit 2 sets a per-processor SynIC page flag | none |
| C10 SyntheticTimer | WHP (mask bit 5; bit 22 also set) | no | time path needs bits 1,2,3 all set **and leaf 6 EAX bit 9 clear** | leaf 6 value unrecorded (C23); timer path itself untested on any guest |
| C11 IntrCtrl | WHP (mask bit 6) | no | VP assist page, EOI/ICR MSRs | none |
| C12 HypercallRegs | WHP (mask bit 7) | no | mandatory | none |
| C13 VpIndex | WHP (mask bit 8) | no | read on every vCPU, must equal the processor number | VP 1 read unrecorded |
| C14 RefTsc | **not offered**: mask bit 9 clear; no code | no | optional; needs EAX bits 1 and 9 | see G3 below |
| C15 GuestIdle | WHP (mask bit 10) | no | optional (EDX bit 5 gate) | comment in `vm.rs:63-64` does not name it (documentation only) |
| C16 Frequency | **not offered**: mask bit 11 clear; properties 0x1007/0x1008 unset | no | optional; frequency MSRs read only if **EDX bit 8**; fallback when 0 untraced | see G2 below |
| C17 FastHypercallOutput etc. | not offered | no | not needed | none |
| C18 flush/IPI family | not offered | no | none expected with recommendations 0x228 | none |
| C19 SignalEvents (mask bit 29) | not offered; the call still arrives as an exit and is served | no | unknown | EBX unrecorded (G6) |
| C20 later bits | not offered | no | none | none |
| C21 leaf 4 recommendations | WHP, seen 0x228 | no | bit 3 enlightened APIC, 5 relaxed timing, 9 no AutoEOI; no flush bits, so no flush hypercalls | none |
| C22 leaf 5 | WHP | no | read only if leaf 6 bit 5 | none |
| C23 leaf 6 | WHP, value unrecorded | no | **bit 9 must be clear** for the Hyper-V time source | unrecorded; the one value that decides the clock |
| C24 leaves 0x40000007+ | unmodelled (WHP) | no | bounded by max leaf; not errors | none |
| C25 leaf 1 HTT/EBX[23:16] | **monitor**: `CpuidResultList2` when `cpus >= 2` | no | topology | none (Linux 2 vCPU run) |
| C26 leaf 0x80000008 | **monitor**, same list | no | topology | none |
| C27 leaf 0x8000001E | unmodelled; a VpSpecific entry makes setup fail | no | topology | none known |
| C28 OSVW | WHP passes host; MSR 0xC0010140 answered by monitor | no | Linux only | none |
| C29 TSC deadline / invariant TSC | unmodelled (WHP) | no | unknown | never read from a guest |

### 2.2 Synthetic MSRs (M01 to M22)

None of these is in `msr::RULES`; none reaches the monitor unless WHP chooses to pass it on. "Served" below therefore means: matrix inference from absence plus the recorded Linux run. Only M01, M02 (and M17, M18 on VP 0) have a direct recorded observation.

| Row | MSR | Call site today [read] | Dialect-dependent today | Windows needs [matrix] | Gap |
|---|---|---|---|---|---|
| M01 | 0x40000000 guest OS id | WHP | no | written first, value 0x0001_040A_00BB_BBBB | none |
| M02 | 0x40000001 hypercall | WHP, page filled by WHP | no | enable, then lock bit 1 because EDX bit 18 is set | **lock write unobserved**: Linux does not write bit 1; the matrix says the platform must accept it. Unconfirmed |
| M03 | 0x40000002 VP index | WHP | no | VP n reads n | VP 1 unrecorded |
| M04 | 0x40000003 reset | **not wired**; no mask bit, so a write probably reaches `UnhandledMsrs` and gets `#GP` under `fault` | no | written only in the restart path if a flag is set (source untraced) | unconfirmed; restart path only |
| M05 | 0x40000010 VP runtime | WHP | no | not found in ntoskrnl | none |
| M06 | 0x40000020 ref counter | WHP | no | baseline clock, 10 MHz | none |
| M07 | 0x40000021 ref TSC page | **not wired**; `hvworker-hv::reftime` model exists, installed nowhere | no | optional (EAX bits 1,9) | G3 |
| M08 | 0x40000022 TSC frequency | **not wired** (mask bit 11 clear) | no | read only if EDX bit 8 | G2 |
| M09 | 0x40000023 APIC frequency | **not wired** | no | same gate | G2 |
| M10 | 0x40000070 EOI | WHP | no | enlightened APIC if leaf 4 bit 3 | none |
| M11 | 0x40000071 ICR | WHP | no | same | none |
| M12 | 0x40000072 TPR | WHP | no | not found | none |
| M13 | 0x40000073 VP assist | WHP | no | written on every vCPU | none |
| M14 | 0x40000080 SCONTROL | WHP | no | not seen in the kernel | open: does the SINT3 timer message arrive if nobody enables the SynIC (unconfirmed) |
| M15 | 0x40000081 SVERSION | WHP | no | not seen | none |
| M16 | 0x40000082 SIEFP | WHP | no | not seen | none |
| M17 | 0x40000083 SIMP | WHP; host posts with `WHvPostVirtualProcessorSynicMessage` | no | per-processor page, slot SINT3 at +0x300 | hvworker posts only to SINT 2 (`vm.rs:67`); the Windows timer message is WHP's, not the monitor's |
| M18 | 0x40000084 EOM | WHP; no exit, so the monitor retries refused posts every 10 ms (`OUTBOX_RETRY`) | no | writes 0 when pending flag set | none |
| M19 | 0x40000090+n SINT | WHP | no | SINT3 vector only, no AutoEOI | none |
| M20 | 0x400000B0.. STIMER | WHP (mask bits 5, 22); no hvworker code | no | config 0x30008, absolute count, message mode | **untested** on any guest |
| M21 | 0x400000F0 guest idle | WHP (mask bit 10) | no | optional (EDX bit 5) | none |
| M22 | other 0x4000_0xxx | unmodelled; unlisted ones `#GP` (default) or read 0 | no | 0x40000040 written 0xF if EDX bit 12; the rest only on root or failure paths | EDX bit 12 unrecorded; if set and WHP passes the write on, `fault` policy gives `#GP` in kernel mode (unconfirmed) |

### 2.3 Hypercalls (H01 to H13)

| Row | Call | Call site today [read] | Dialect-dependent today | Windows needs [matrix] | Gap |
|---|---|---|---|---|---|
| H01 | 0x5C slow | monitor, to the VMBus host | no | vmbus.sys | none |
| H02 | 0x5C fast | **stubbed**: success, no effect (`hypercall.rs:92`) | no | unknown | a guest that sent it would think it was delivered; not counted separately |
| H03 | 0x5D fast | monitor `Effect::SignalEvent` | no | vmbus.sys | none |
| H04 | 0x5D slow | monitor | no | unknown | none |
| H05 to H07 | 0x95, 0x96, 0xC1 | refused 0x0002 | no | root-side | none |
| H08 | all other codes | refused 0x0002, first 16 logged | no | see H11 to H13 | none |
| H09 | status values | only 0 and 0x0002 exist in code; others `TODO(src)` | no | n/a | status table unread |
| H10 | exit plumbing | `EXITS` bits 1, 5, 10 | no | n/a | none |
| H11 | 0x0046 | refused 0x0002; **issued only if leaf 3 EBX bit 1**, unrecorded | no | optional, non-fatal | record EBX |
| H12 | 0x8001 | refused 0x0002 | no | **issued unconditionally** after the hypercall page is up; error leaves the capability mask 0, not fatal (K10) | none |
| H13 | 0x10001, 0x0002/0x10002, 0x10008, 0x1000a | refused 0x0002 | no | gated by leaf 4 bits and EBX; none expected with 0x228 | none until recommendations change |

## 3. What a Windows guest needs, checked against the call sites

| Need (from the ntoskrnl reading) | Met today? | Basis |
|---|---|---|
| Leaf 1 ECX bit 31, vendor "Microsoft Hv", signature `Hv#1` | **Yes, inferred** | WHP builds them for `HypervisorPresent`+`Hv1` (mask bits 0, 1), seen by Linux on this host; dialect-independent |
| Leaf 3 EAX bit 5 (the one mandatory privilege bit) | **Yes** | EAX 0x47f seen in a Linux boot with this mask [matrix `guest.linux`] |
| Guest OS id MSR 0x40000000, hypercall MSR 0x40000001, page at the written frame | **Yes** | recorded by `hvworker-sys/tests/hypercall.rs` on this host; lock-bit write (bit 1) not exercised |
| Hyper-V time path: leaf 3 EAX bits 1,2,3 and leaf 6 EAX bit 9 clear | **EAX yes, leaf 6 unknown** | 0x47f has bits 1,2,3; leaf 6 never recorded |
| Reference counter 0x40000020 | **Yes (inferred)** | Linux used `hyperv_clocksource_msr` |
| Reference TSC page 0x40000021 | **No, deliberately** | mask bit 9 clear; Windows falls back to the MSR counter and boots |
| Frequency MSRs 0x40000022/23 (gate EDX bit 8) | **No** | mask bit 11 clear; EDX 0x60030 has bit 8 clear; Windows then reads 0 and the fallback was not traced |
| Synthetic timer in message mode on SINT3 | **Offered, never exercised** | mask bits 5, 22; WHP-served; no guest has armed one |
| Hypercalls 0x46 and 0x8001 | **0x8001 refused (fine), 0x46 likely never sent** | handler answers 0x0002 to both; EBX bit 1 unrecorded |

Net: nothing in the **detection and hypercall-page** chain is missing, and the Windows kernel should boot with the generic timers. The enlightenments that are missing are all optional for boot: TSC page and frequency MSRs. What is not known is the leaf 3 EBX/EDX and leaf 6 values for the current mask, and whether the timer path works.

## 4. Gaps, ranked

1. **G1. Leaf values for the current mask are unrecorded (C02, C04, C05 EBX, C06 EDX, C22, C23, C24).** Decides: whether Windows takes the Hyper-V clock (leaf 6 bit 9), whether 0x46 is sent (EBX bit 1), whether the NPIEP write happens (EDX bit 12). No code gap; a measurement gap. The reader already exists: `hvworker-sys/tests/cpuid.rs` (ignored; reads leaves 0x40000000, 1 and, in the MSR test, 3) and `which_synthetic_feature_masks_setup_accepts`.
2. **G2. Frequency MSRs not offered (C16, M08, M09).** Windows reads 0 and its fallback is untraced (K22 conf. L). A Windows guest has no `tsc_early_khz` command line.
3. **G3. Reference TSC page not offered (C14, M07).** Not needed for boot (K20); matters for time precision and for the IC time-sample reference time (`ghidra-icsvc-findings.md`).
4. **G4. STIMER and SINT3 untested; SCONTROL not written by ntoskrnl.** Whether WHP delivers the timer message without the guest enabling the SynIC is unconfirmed.
5. **G5. H02 fast PostMessage stub** answers success without delivery.
6. **G6. The mask and exit set are constants**, so the dialect cannot select any enlightenment. Every fix above needs this first.
7. **G7. `docs/windows-guest-plan.md` section 4 and the `vm.rs:63-64` comment** still describe `minimal_leaf` as the leaf source and omit mask bits 10 and 22 (matrix G8, G9): documentation only.

## 5. Smallest change that closes each gap behind the Windows dialect

All of these follow the AGENTS invariant: a new Windows-shaped behaviour is a `VmConfig` field off by default, refused unless `dialect == Windows`, and the Linux path is byte-identical. None is implemented here; the hypothesis behind each is **unconfirmed** until a partition run, which needs the owner's word.

**Common first step (G6).** In `vm.rs`/`handle.rs`, replace the use of the `SYNTHETIC_MASK` constant with `fn synthetic_mask(config: &VmConfig) -> u64` that returns the constant unless a field below is set. Test (pure, no partition): `synthetic_mask(&VmConfig::default()) == 0x0040_05ff`; with the dialect Linux and each new field set `check_*` returns the usage error (as `windows_disk` does at `config.rs:545-553`); with Windows and one field set the mask is the constant OR that one bit and nothing else. This also pins `the_windows_flags_change_nothing_but_their_own_fields`.

- **G2 (frequency MSRs).** New field `VmConfig::windows_frequency_msrs: bool`; when set, `mask |= 1 << 11`. Do **not** emulate in the monitor: the monitor's MSR table would only see the access if WHP passed it, and the TLFS layout is unread. Proposed test (pure): the mask test above. Proposed test (ignored, owner's word, extends `hvworker-sys/tests/cpuid.rs`): with the bit set, leaf 3 EDX bit 8 is set and `rdmsr` 0x40000022 returns non-zero; **both are predictions**, not facts. If EDX bit 8 does not appear, the second step is to set properties 0x1007 and 0x1008 before setup (header-level existence only).
- **G3 (reference TSC page).** Same shape: `windows_reference_tsc: bool`, `mask |= 1 << 9`. Pure test as above. Ignored test: leaf 3 EAX bit 9 set, `rdmsr 0x40000021` accepts a write with bit 0 and a page frame, and the page's sequence word becomes non-zero (layout from K21). The `hvworker-hv::reftime` model then stays a test oracle for that page and is not wired; wiring it would also need an MSR-action-list `Exit` entry for a synthetic MSR, which is unconfirmed to be accepted.
- **G1 (leaf record).** No source change: add leaf 0x40000003 EBX/EDX and 0x40000004 to 0x40000006 to the existing ignored read in `hvworker-sys/tests/cpuid.rs`, printing them as the existing lines do. Pass criterion: the printed values are pasted into matrix rows C04, C05, C06, C22, C23.
- **G4 (STIMER).** No source change before a measurement. Ignored test, one vCPU, real-mode guest: write SIMP, SINT3, STIMER0_CONFIG 0x30008 and STIMER0_COUNT = counter + delta, then poll the SINT3 slot for a message type 0x80000010 with SCONTROL both written and not written. That answers whether a monitor-side SCONTROL enable is needed (the monitor cannot write a guest's MSR itself without a register call; `Partition::set_registers` of the SCONTROL register would be the smallest hook).
- **G5 (H02).** Smallest change that stays inside the invariants: count it. Add `HypercallHandler` field `fast_post_messages: u32` and show it in the report line only when non-zero, so a Linux report stays unchanged; unit test in `hypercall/tests.rs`: a fast 0x5C increments it, returns status 0, and a run that never sends one prints no new line. Changing the answer (refuse) needs the status table (H09, `TODO(src)`), so is not proposed.
- **H12/H11.** No change. A test that pins today's behaviour already belongs in `hypercall/tests.rs`: 0x8001 slow and 0x0046 slow return 0x0002, leave the input page untouched and are logged. Check it exists before adding; this audit did not read that file in full.

## 6. What WHP handles versus what a VMM must emulate on an MSR or CPUID exit

- **CPUID.** WHP computes the result; a VMM sees a CPUID exit only if it sets `X64CpuidExit` and lists the leaf in `CpuidExitList` [hdr]. hvworker does neither, so it **emulates no CPUID leaf**; it only overrides two leaves through `CpuidResultList2`. A VMM that took the exit would receive the default result in the `DefaultResult*` fields and write RAX..RDX and RIP itself [hdr]. Behaviour of the hypervisor leaves (0x4000_00xx) under an exit or override list: **unconfirmed**.
- **MSR.** WHP serves the architectural MSRs and, from the recorded runs, the Hyper-V synthetic ones the mask offers (**inferred, not observed MSR by MSR**). A VMM must emulate only what it asks to receive: an MSR in the action list with `Exit`, or any unimplemented MSR when `UnhandledMsrs` is on [hdr]. On such an exit the VMM writes RAX/RDX (read) and RIP, or injects `#GP`; hvworker does this in `exits.rs::msr_exit`. Whether a Hyper-V MSR the mask does not offer arrives as an exit or as WHP's own `#GP` is **unconfirmed**.
- **Hypercalls.** With `HypercallExit` on, calls reach the VMM; the hypercall page body (`vmmcall; ret` on this AMD host) is WHP's. Whether WHP keeps any call to itself is **unconfirmed**; the recorded runs show only 0x5C and 0x5D reaching the monitor.

## 7. Report

- Doc: `D:\code\hvworker\docs\enlightenment-wiring-audit-2026-12-20.md`.
- Rows by status (64): answered 42 (35 WHP, 7 monitor), refused 7, stubbed 1, not wired 14.
- Dialect dependence today: **none** for any row (`handle.rs` never reads `dialect`; mask, exits, MSR table and hypercall handler are constants).
- Top gaps: leaf values unrecorded (G1); frequency MSRs and TSC page not offered (G2, G3); STIMER/SINT3 untested (G4); fast `HvPostMessage` stub (G5); no dialect hook for the mask (G6). Windows detection and the hypercall page are met.
- Not confirmed: every statement about what WHP serves beyond the header and the recorded Linux runs; `msdocs` carries no WHP document.

**Update 2026-12-20 (60b6a15):** the counts and rows above were read at `cab3d04` and are unchanged as a description of that tree. Gaps that moved: **G6** (the mask is a constant) is closed for the two bits below by `hvworker_vm::vm::clock_mask::synthetic_mask(&VmConfig) -> u64`, which returns `DEFAULT_MASK` 0x0040_05ff unless a field is set; **G2** (frequency registers) is a request behind `VmConfig::windows_frequency_msrs` (mask bit 11, flag `--windows-frequency-msrs`) and **G3** (reference TSC page) behind `VmConfig::windows_reference_tsc` (bit 9, flag `--windows-reference-tsc`); each is refused unless the dialect is Windows and the Linux mask and report are unchanged. As section 5 predicted, what the platform then serves is **unconfirmed**: nothing records leaf 3 EDX bit 8 or the MSR values. **G1** is now a test but not a measurement: `the_windows_mask_leaf_values_are_recorded` in `crates/hvworker-sys/tests/cpuid.rs` is ignored and needs the owner's approval for one partition run. **G4, G5 and G7** are untouched, and `docs/windows-guest-plan.md` still carries the stale mask text. The reference-time model `hvworker_hv::reftime` is still not wired. Tests: `vm::clock_mask::tests` (3) and the CLI and report tests named in `ROADMAP.md` row `win.clock.optins`, passed 2026-12-20 on a `git archive` copy of 60b6a15.

**Update 2026-12-20 (39bc014): outcomes of the real runs.** The ignored recordings ran on a real partition on 2026-12-20 (`docs/partition-run-2026-12-20.md`, with its section 'Correction'; a real-mode stub guest, no Windows guest). **G1 is recorded:** with mask 0x400fff leaf 3 is EAX 0xe7f (bit 9 set) and EDX 0xe0130 (bit 8 set), leaf 4 EAX 0x228, leaf 5 EAX 0xf0 EBX 0x800 ECX 0x1740, leaf 6 EAX 0xe (bit 9 clear). **G2 outcome:** with mask bit 11 WHP serves `rdmsr 0x40000022` and `0x40000023` itself with the host's values (4299903646 and 200000000), the partition properties 0x1007 and 0x1008 override them (unit Hz), a write faults with `#GP`, and no MSR exit occurs, so no handler is needed in the monitor; an earlier entry that said the MSRs read 0 was a defect of the recording tests (RIP not stepped), corrected in 39bc014. **G3:** the leaf bit is set; no test wrote MSR 0x40000021, so whether WHP serves the reference TSC page is **unverified** and the monitor serves nothing there. **G5 and the profile hook of G6:** the Windows hypercall profile counts each refused call by code and names the calls the decompile expects, the fast `HvPostMessage` is counted as stubbed (`ROADMAP.md` row `win.hypercall.profile`; `hypercall::tests`, 18, passed 2026-12-20 on a `git archive` copy of 39bc014). **G4 and G7** are untouched.

## Update 2026-12-20 (38ccf54)

**G5 and the profile hook of G6** now have a reading behind them: `docs/windows-hypercalls-ghidra-2026-12-20.md` (8e81c99, from decompile) confirms six of the entries of `WINDOWS_EXPECTED_CALLS`, names `0x000a` as the hypervisor-debugger call by its PDB function name and lists the calls and the control-word bits (fast at bit 16, nested at bit 31) the guest uses; it proposes entries and edits nothing. A later commit, c933130, changes the table; it landed while this note was written and is not reviewed here, so the rows above are not re-counted. **G1 to G4 and G7** are unchanged from the update of 39bc014. PIT ticks reach a legacy guest since dafc5ff (`dev.pit.delivery`), which touches the interrupt rows only for the 8259 path of a Multiboot guest, not the Windows synthetic interrupt model. `ROADMAP.md` row `win.hypercalls`.
