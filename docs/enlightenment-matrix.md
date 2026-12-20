# Enlightenment coverage matrix: every Hyper-V CPUID leaf and feature bit, synthetic MSR and hypercall against hvworker (2026-12-19)

Row `hv.enlightenments.matrix` of `docs/architecture-review-2026-12-19.md` (section 3, item 3; section 4.1). Documents only: nothing was
run, no partition was started, nothing was downloaded, no code was changed. The table is built by reading the code and the documents
named below, on 2026-12-19, in the tree at HEAD 73de902 plus other agents' uncommitted edits (none of them touch the files cited here
except as stated).

## 0. How to read it

**Tags used in the "source" and "who needs it" columns.**

| Tag | Meaning |
|---|---|
| `[hdr]` | Windows SDK 10.0.26100.0 `WinHvPlatformDefs.h`, read raw (`docs/sources.md` S9). The one first-hand Microsoft source in this project for the synthetic-feature bits. Line numbers are of that file |
| `[crate]` | a comment in `crates/hvworker-hv` that cites TLFS 6.0b or HVREQ from local copies the catalogue does not serve (`docs/sources.md` S10). **Second-hand**: not re-read for this note; the TLFS notes (`hvworker-src-tlfs.md`) are outside the repository |
| `[obs]` | read from Microsoft binaries in Ghidra, `docs/vmbus-observed.md` (`docs/sources.md` S11), one Windows build, host side |
| `[run: ...]` | a recorded real-guest run: `ROADMAP.md` rows `feas.synic`, `hv.interface`, `guest.linux`; `docs/boot-log-notes.md`; `docs/regression-2026-12-19.md` (sections named). All Linux 6.6.87.2 (the host's WSL2 kernel) on this AMD host |
| `unconfirmed (from memory)` | the author's recollection of the Linux or Hyper-V interface. **No index below is to be used in code until it is read from the TLFS 6.0b copy (`src.tlfs`, ROADMAP `hv.freqmsr`)** |
| `unconfirmed` | no source and no run says it |

No TLFS section is available through the `primarysource` catalogue (`docs/windows-vmbus-needs.md` section 1: searched and empty), so
no row has a catalogue ref. A row whose only citation is `[crate]` is a recorded reading, not a verified one.

**"hvworker today" vocabulary** (the first word of the cell, used for the counts in section 7).

| Word | Meaning |
|---|---|
| `answered (platform)` | WHP (the hypervisor) serves it; hvworker only sets a feature bit or a partition property. No hvworker code reads or writes it |
| `answered (monitor)` | hvworker's own code answers it (the MSR table, the hypercall handler, the CPUID result list) |
| `faulted` | the guest got `#GP(0)` from the monitor's policy |
| `refused` | a hypercall answered with an error status (0x0002) |
| `stubbed` | answered with success and no effect |
| `not offered` | the feature bit that would make the platform serve it is clear, so the guest is told it is absent |
| `unmodelled` | nothing in hvworker handles it and no run has shown whether the platform does |

**"Verified by a real-guest run?"** says `yes` only when a recorded run exercised that row; `partly` when a run shows something near it
(for example a log line) and the row says what; `no` otherwise. Every `yes` is a Linux guest. There is no Windows guest run of any row.

## 1. Who answers what (the finding that shapes the whole table)

1. **The hypervisor, not hvworker, builds the Hyper-V CPUID leaves and serves the synthetic MSRs.** `Vm` sets one partition property,
   `SyntheticProcessorFeaturesBanks` (0x100C), to `SYNTHETIC_MASK = 0x0040_05ff` (`crates/hvworker-vm/src/vm.rs:56`,
   `vm/handle.rs:208`), plus `LocalApicEmulationMode` = 1 (xApic) and `ExtendedVmExits` = `EXITS` = bits 1, 5 and 10 = 0x422
   (`vm.rs:44-52`). `hvworker_hv::cpuid::minimal_leaf` is **not installed anywhere in the product**: a search of `crates/` finds it
   only in `hvworker-hv/tests/hardening.rs` and `hardening2.rs`. `docs/windows-guest-plan.md` section 4 ("the Hyper-V leaves through
   0x40000006 (`hvworker-hv::minimal_leaf`)") describes it as if it were the source of the guest's leaves; it is not. The guest's leaves
   are WHP's.
2. **The monitor's own MSR table has three rows, all AMD** (`crates/hvworker-vm/src/msr.rs`, `RULES`). No Hyper-V synthetic MSR is
   in it, and `X64MsrExitBitmap.UnhandledMsrs` is on, so any MSR WHP does not serve comes to the monitor and is counted by index in the
   report. **In every recorded run the only MSRs in that report are the AMD ones of section 5** (`docs/regression-2026-12-19.md`
   section 3 item 4 "in every run"; section 5.2 row c). So every `0x4000_00xx` MSR the Linux guest touched was served by WHP, and the
   others were never touched. This is an inference from the absence of a report line, not an observation of each access.
3. **Hypercalls reach the monitor** because `ExtendedVmExits` has the hypercall exit (bit 5). The handler
   (`crates/hvworker-vm/src/hypercall.rs`) implements two codes.
4. **Decode of the mask 0x0040_05ff** against `[hdr]` `WHV_SYNTHETIC_PROCESSOR_FEATURES` (`WinHvPlatformDefs.h:1893-2048`). The comment
   in `vm.rs:54-55` names bits 0 to 8 only; the mask also has **bit 10 (`AccessGuestIdleReg`) and bit 22 (`DirectSyntheticTimers`)**,
   which `docs/smp-plan.md` section 4 records as "not named in the repository". They are named by the header:

   | Bit | `[hdr]` name | In 0x4005ff? |
   |---|---|---|
   | 0 | HypervisorPresent | set |
   | 1 | Hv1 | set |
   | 2 | AccessVpRunTimeReg | set |
   | 3 | AccessPartitionReferenceCounter | set |
   | 4 | AccessSynicRegs | set |
   | 5 | AccessSyntheticTimerRegs | set |
   | 6 | AccessIntrCtrlRegs | set |
   | 7 | AccessHypercallRegs | set |
   | 8 | AccessVpIndex | set |
   | 9 | AccessPartitionReferenceTsc | **clear** |
   | 10 | AccessGuestIdleReg | set |
   | 11 | AccessFrequencyRegs | **clear** |
   | 15, 18, 24 to 30, 31 to 38 | extended GVA ranges, FastHypercallOutput, ExtendedProcessorMasks, TbFlushHypercalls, SyntheticClusterIpi, NotifyLongSpinWait, QueryNumaDistance, SignalEvents, RetargetDeviceInterrupt, and the later group | clear |
   | 22 | DirectSyntheticTimers | set |

   Check against a run: mask bits 2 to 8 are the privilege bits 0 to 6 of leaf 0x40000003 EAX and mask bit 10 is privilege bit 10, so
   the mask predicts EAX = 0x7f | 0x400 = 0x47f. The first Linux boot with this mask printed "privilege flags 0x47f" (`[run: ROADMAP
   guest.linux]`). The header and the run agree.

## 2. CPUID leaves and feature bits

| ID | Item | Index / value | Source | Who needs it | hvworker today | Real-guest run? | Gap / work |
|---|---|---|---|---|---|---|---|
| C01 | Hypervisor present (leaf 1 ECX bit 31) | leaf 1, ECX bit 31 | `[crate]` cpuid.rs `HYPERVISOR_PRESENT_*` (TLFS 6.0b 2.2 p.4, HVREQ); `[hdr]` mask bit 0 | Linux detects Hyper-V from it (`Hypervisor detected: Microsoft Hyper-V`, `[run: regression 2a]`). Windows: unconfirmed | answered (platform): mask bit 0; a default partition shows 0 (`[run: ROADMAP feas.synic]`) | yes (`crates/hvworker-sys/tests/cpuid.rs`, ignored; regression 2a) | none |
| C02 | Max hypervisor leaf and vendor "Microsoft Hv" | leaf 0x40000000; EAX = max leaf; EBX/ECX/EDX = "Micr","osof","t Hv" | `[crate]` cpuid.rs (TLFS 6.0b 2.2-2.4, HVREQ); constants tested by `cpuid::tests::vendor_is_microsoft_hv` | Linux: yes (detection). Windows: unconfirmed | answered (platform): mask bit 1 (Hv1). `minimal_leaf` (max 0x40000005) is a model that is not installed | partly: max leaf read as 0x40000006 with mask 0x183 on 2026-12-17 (`[run: ROADMAP feas.synic]`); not re-recorded for 0x4005ff | record leaves 0x40000000 to 0x40000006 raw for the current mask (needs an ignored test run, owner's word) |
| C03 | Interface signature `Hv#1` | leaf 0x40000001 EAX = 0x31237648 | `[crate]` cpuid.rs `SIGNATURE_HV1` (TLFS 6.0b 2.3-2.4, HVREQ) | Linux: yes. Windows: unconfirmed | answered (platform) | yes (`feas.synic`, mask 0x183) | none |
| C04 | System identity | leaf 0x40000002 (build, version; zero until GUEST_OS_ID is set per cpuid.rs) | `[crate]` cpuid.rs `LEAF_SYSTEM_IDENTITY` (TLFS 6.0b 2.4) | unconfirmed (from memory: Linux prints it) | answered (platform); value not recorded | no | record the value; it would show which Hyper-V build WHP imitates |
| C05 | Features: partition privilege mask | leaf 0x40000003 EAX = privilege bits 31:0, EBX = bits 63:32 | `[crate]` cpuid.rs `privilege::*` (TLFS 6.0b 2.4, 4.2.2, HVREQ); EAX decode in section 1 | Linux reads it to choose paths (`privilege flags 0x47f`). Windows: unconfirmed | answered (platform): EAX = 0x47f (predicted by the mask and read in the first Linux boot). **EBX (PostMessages, SignalEvents, ConnectPort bits) not recorded** | partly: EAX yes (`guest.linux`); EBX no | record EBX. The guest made PostMessage and SignalEvent hypercalls and WHP delivered them as exits, though the mask has no `SignalEvents` bit (bit 29, `[hdr]`): whether leaf 3 EBX advertises them is **unconfirmed** |
| C06 | EDX "miscellaneous features" | leaf 0x40000003 EDX | `[crate]` cpuid.rs says only "feature identification"; value from `[run: ROADMAP guest.linux]`: `misc 0x60030` | Linux: reads bit 8 (frequency MSRs) and the timer bits. The roadmap's "misc bit 8 clear" is the repository's own statement (`docs/linux-guest-plan.md`, ROADMAP `guest.linux`). Bit names: unconfirmed (from memory) | answered (platform): 0x60030 = bits 4, 5, 17, 18; bit 8 clear | partly (`guest.linux` log line) | decode the four set bits from the TLFS copy. Mask bit 22 `DirectSyntheticTimers` is set, and the value shows neither bit 19 (unconfirmed (from memory): the Linux "direct mode" bit) nor any bit the repository can name: whether the guest is told direct-mode timers exist is **unconfirmed** |
| C07 | Privilege `AccessVpRunTimeReg` (mask bit 2, priv bit 0) | see M05 | `[hdr]` | unconfirmed | answered (platform) | no (offered; use not observed) | none until a guest reads it |
| C08 | Privilege `AccessPartitionReferenceCounter` (mask bit 3) | see M06 | `[hdr]`; `[crate]` msr.rs `TIME_REF_COUNT` | Linux: the clocksource is `hyperv_clocksource_msr` (`[run: regression 2a]`) | answered (platform) | yes (the clocksource name) | none |
| C09 | Privilege `AccessSynicRegs` (mask bit 4) | see M14 to M19 | `[hdr]`; `[crate]` | Linux VMBus: yes | answered (platform); needs `LocalApicEmulationMode` != none, else `WHvSetupPartition` fails 0xC0350005 (`[run: ROADMAP feas.synic]`) | yes | none |
| C10 | Privilege `AccessSyntheticTimerRegs` (mask bit 5) | see M20 | `[hdr]`; `[crate]` | Linux clock event: unconfirmed (from memory). Windows: unconfirmed | answered (platform): bit set | no (**timers untested on a guest**, `docs/windows-guest-plan.md` section 4) | section 6 gap G4 |
| C11 | Privilege `AccessIntrCtrlRegs` (mask bit 6): EOI, ICR, TPR and the VP assist page | see M10 to M13 | `[hdr]` comment at the bit | Linux: `Hyper-V: Using enlightened APIC (xapic mode)` (`[run: regression 2a]`) | answered (platform) | partly (log line; the MSR indices Linux wrote are not recorded) | none |
| C12 | Privilege `AccessHypercallRegs` (mask bit 7) | see M01, M02 | `[hdr]`; `[crate]` "must be set" (HVREQ) | Linux, Windows: unconfirmed for Windows | answered (platform) | yes (`crates/hvworker-sys/tests/hypercall.rs`) | none |
| C13 | Privilege `AccessVpIndex` (mask bit 8) | see M03 | `[hdr]`; `[crate]` "must be set" | Linux: yes | answered (platform) | yes (VP 0 reads 0) | none |
| C14 | Privilege `AccessPartitionReferenceTsc` (mask bit 9) | see M07 | `[hdr]` | Windows: unconfirmed. Linux uses it when offered: unconfirmed (from memory) | **not offered** | yes, by absence: the clocksource is the MSR one | G3 |
| C15 | Privilege `AccessGuestIdleReg` (mask bit 10; leaf 3 EAX bit 10 of 0x47f) | see M21 | `[hdr]` | unconfirmed | answered (platform): bit set | no | name it in `vm.rs:54-55` comment and in `docs/smp-plan.md` |
| C16 | Privilege `AccessFrequencyRegs` (mask bit 11) | see M08, M09 | `[hdr]` | Linux: avoided the `tsc_early_khz`/`lpj` command line workaround only if offered (`docs/linux-guest-plan.md`) | **not offered** | yes, by absence: the guest needed `tsc_early_khz=3000000 lpj=12000000` (`guest.linux`; `docs/irq-clash-notes.md`) | G2 |
| C17 | `FastHypercallOutput` (mask bit 18), `ExtendedGvaRanges` (15) | none used | `[hdr]` | unconfirmed | not offered | no | none until a guest asks |
| C18 | Flush and IPI family: `ExtendedProcessorMasks` (24), `TbFlushHypercalls` (25), `SyntheticClusterIpi` (26), `NotifyLongSpinWait` (27), `QueryNumaDistance` (28), `RetargetDeviceInterrupt` (30) | codes: see H07 | `[hdr]` | Windows: unconfirmed whether it uses them | not offered | yes for Linux, by absence: 14 hypercalls of 2 codes in a 2 vCPU boot (regression 2a, row d) | G7 |
| C19 | `SignalEvents` (mask bit 29) | HvSignalEvent | `[hdr]` | Linux VMBus uses the call (`hypercalls 0x5d`) | not offered by the mask; the call still reaches the monitor (see C05) | yes | resolve with the leaf 3 EBX record |
| C20 | Later mask bits 31 to 38 (`RestoreTime`, `EnlightenedVmcs`, `NestedDebugCtl`, `SyntheticTimeUnhaltedTimer`, `IdleSpecCtrl`, `WakeVps`, `AccessVpRegs`) | none | `[hdr]` | nested use and others: unconfirmed | not offered | no | none |
| C21 | Implementation recommendations | leaf 0x40000004 EAX = 0x228 (bits 3, 5, 9) | value from `[run: ROADMAP guest.linux]` ("hints 0x228"); `[crate]` cpuid.rs says only "recommendations" | Linux chooses paths from it. Bit meanings: unconfirmed (from memory): bit 3 APIC MSRs, bit 5 relaxed timing, bit 9 "deprecate AutoEOI" | answered (platform) | partly (the value; the decode is memory) | decode from the TLFS copy. No flush or IPI recommendation bit is set, consistent with C18 |
| C22 | Implementation limits | leaf 0x40000005 | `[crate]` cpuid.rs (TLFS 6.0b 2.4) | unconfirmed | answered (platform); value not recorded | no | record it |
| C23 | Hardware features | leaf 0x40000006 | `[crate]` cpuid.rs `LEAF_HARDWARE_FEATURES` ("not part of the minimal Hv#1 set") | unconfirmed | answered (platform) (max leaf was 0x40000006); value not recorded | no | record it |
| C24 | Leaves 0x40000007 to 0x4000000A and beyond | none | `[crate]` cpuid.rs `TODO(src)` ("root-only or nested features per the TLFS; layouts not in the notes") | Linux probes some of them: unconfirmed (from memory) | unmodelled; max leaf as WHP reports it | no | record the max leaf for the current mask |
| C25 | Topology: leaf 1 HTT (EDX bit 28) and EBX[23:16] | per `topology_overrides(cpus)` | `docs/apic-id-notes.md` section 10 (measured on this host); code `cpuid.rs::topology_overrides` | Linux SMP bring-up | answered (monitor): `CpuidResultList2` set when cpus >= 2 (`vm/handle.rs:197-206`) | yes (2 vCPUs: `smp: Brought up 1 node, 2 CPUs`, regression 2d) | none |
| C26 | Leaf 0x80000008 NC and ApicIdSize | same | same | same | answered (monitor), same call | yes, same run | none |
| C27 | Leaf 0x8000001E core id | not overridden: a `VpSpecific` entry makes setup fail 0xC035000E | `docs/apic-id-notes.md` section 10; `cpuid.rs` doc comment | Linux topology | unmodelled: WHP's answer (core id 0 on every processor) stands | yes (2 vCPUs boot) | none known |
| C28 | Leaf 0x80000001 OSVW feature bit (host CPUID passed through) | bit position unconfirmed (from memory: ECX bit 9) | `docs/boot-log-notes.md` A: "CPUID tells it OSVW exists (the guest sees the host's CPUID leaf)" | Linux AMD errata code | answered (platform): host value; leads to the read in A01 | yes (`boot-fix-5.log`: no `unchecked MSR` line after the table) | none; decision of the owner whether to mask it |
| C29 | CPUID TSC-deadline timer bit and TSC invariance bit | leaf 1 ECX bit 24; 0x80000007 EDX bit 8 (both unconfirmed (from memory)) | `docs/windows-guest-plan.md` U16 ("CPUID bit not read") | Windows time: unconfirmed. Linux marked the TSC unstable (`boot-log-notes.md` G) | unmodelled | no | read the two bits from a guest (section 6) |

## 3. Synthetic MSRs

Indices are labelled by source in the second column: the ones in `crates/hvworker-hv/src/msr.rs` carry `[crate]`; the others are
`unconfirmed (from memory)` and are listed so the table is complete, **not** to be copied into code.

| ID | Item | Index / value | Source | Who needs it | hvworker today | Real-guest run? | Gap / work |
|---|---|---|---|---|---|---|---|
| M01 | `HV_X64_MSR_GUEST_OS_ID` | 0x40000000; partition-wide; must be non-zero before the hypercall page is enabled | `[crate]` msr.rs (TLFS 6.0b 2.6 pp.13-14, HVREQ); test `msr::tests::indices_match_the_notes` | Linux writes it; Windows: unconfirmed | answered (platform) | yes (`hvworker-sys/tests/hypercall.rs`, guest wrote it and the page appeared) | none |
| M02 | `HV_X64_MSR_HYPERCALL` | 0x40000001; PFN in bits 63:12, bit 1 Locked (bit 0, the enable, is not recorded in `msr.rs`: unconfirmed) | `[crate]` msr.rs (TLFS 6.0b 3.13 pp.26-27) | Linux, Windows: unconfirmed for Windows | answered (platform): the hypervisor fills an overlay page, `0F 01 D9 C3` (vmmcall; ret) on this AMD host; the host's mapping stays zero | yes (`ROADMAP hv.interface`, 2026-12-17) | an Intel host would show a different page body: unconfirmed |
| M03 | `HV_X64_MSR_VP_INDEX` | 0x40000002 | `[crate]` msr.rs (HVREQ, TLFS 6.0b 4.2.2) | Linux maps CPU to VP: unconfirmed (from memory) | answered (platform) | partly: VP 0 reads 0 (`feas.synic`); VP 1 reading 1 is not recorded (`docs/smp-plan.md` section 4 marks it unconfirmed) | record VP 1 in the 2 vCPU run |
| M04 | `HV_X64_MSR_RESET` | 0x40000003 (unconfirmed (from memory)) | none (`msr.rs` `TODO(src)`: "reset ... MSRs have no number in the notes") | Windows: unconfirmed | not offered (no mask bit in `[hdr]`; the recommendation "use reset MSR" is clear in C21 per the memory decode) | no | none |
| M05 | `HV_X64_MSR_VP_RUNTIME` | 0x40000010 (unconfirmed (from memory)); `[hdr]` has the WHP register `WHvRegisterVpRuntime` (:300, :811) | `[hdr]` for existence only | unconfirmed | answered (platform): bit 2 set | no | none |
| M06 | `HV_X64_MSR_TIME_REF_COUNT` | 0x40000020; read-only; 100 ns units; partition-wide | `[crate]` msr.rs (TLFS 6.0b 12.4 p.135) and `[obs]` (`winhvr.sys` maps register 0x90004 to it) | Linux clocksource `hyperv_clocksource_msr`. Windows: unconfirmed | answered (platform) | yes by name only: `clocksource: Switched to clocksource hyperv_clocksource_msr` (regression 2a). The index the guest read is not logged | section 4 |
| M07 | `HV_X64_MSR_REFERENCE_TSC` (the TSC page) | 0x40000021 (unconfirmed (from memory)); `[hdr]` has `WHvRegisterReferenceTsc` and `WHvRegisterReferenceTscSequence` (:304-305, :816-817) | none for the index; layout also unrecorded (`msr.rs` `TODO(src)`) | Linux prefers it over the MSR clocksource when offered: unconfirmed (from memory). Windows: unconfirmed | **not offered** (mask bit 9 clear) | by absence | G3 |
| M08 | `HV_X64_MSR_TSC_FREQUENCY` | 0x40000022 (unconfirmed (from memory)) | none (`msr.rs` `TODO(src)`) | Linux: yes, its absence forced `tsc_early_khz` | **not offered** (mask bit 11 clear; leaf 3 EDX bit 8 clear) | yes, by absence (`guest.linux`) | G2 |
| M09 | `HV_X64_MSR_APIC_FREQUENCY` | 0x40000023 (unconfirmed (from memory)) | none | Linux: yes (the lapic timer calibration) | **not offered** | by absence | G2 |
| M10 | `HV_X64_MSR_EOI` | 0x40000070 (unconfirmed (from memory)); `[crate]` msr.rs says only "at 0x40000070 and following" | `[crate]` `TODO(src)` | Linux enlightened APIC | answered (platform): bit 6 | partly (log line) | none |
| M11 | `HV_X64_MSR_ICR` | 0x40000071 (unconfirmed (from memory)) | none | same | answered (platform) | partly | none |
| M12 | `HV_X64_MSR_TPR` | 0x40000072 (unconfirmed (from memory)) | none | same | answered (platform) | partly | none |
| M13 | `HV_X64_MSR_VP_ASSIST_PAGE` | 0x40000073 (unconfirmed (from memory)); `[hdr]` has `WHvRegisterVpAssistPage` (:303, :814) and the bit 6 comment names "the VP assist page" | `[hdr]` for existence only | Linux and Windows: unconfirmed | answered (platform): bit 6 | no | none until a guest uses it |
| M14 | `SCONTROL` | 0x40000080; per VP; bit 0 enable | `[crate]` msr.rs (TLFS 6.0b 11.8 p.115); `[hdr]` `WHvRegisterScontrol` | Linux VMBus | answered (platform) | yes on VP 0 (write 1 reads back 1: `ROADMAP feas.synic`); VP 1 not separately recorded | none |
| M15 | `SVERSION` | 0x40000081; read-only, 1; a write is `#GP` | `[crate]` msr.rs (TLFS 6.0b 11.8) | Linux | answered (platform) | yes (reads 1, `feas.synic`) | none |
| M16 | `SIEFP` | 0x40000082; per VP | `[crate]` msr.rs | Linux VMBus event flags | answered (platform); the hypervisor owns the page, so the host signals with `WHvSignalVirtualProcessorSynicEvent` (`guest.linux`) | yes (`guest.linux` third run) | none |
| M17 | `SIMP` | 0x40000083; per VP | `[crate]` msr.rs | Linux VMBus messages | answered (platform); host posts with `WHvPostVirtualProcessorSynicMessage` | yes (`hv.interface`; every Linux run) | none |
| M18 | `EOM` | 0x40000084; a write makes the hypervisor rescan the VP's queue; reads 0 | `[crate]` msr.rs (TLFS 6.0b 11.8 p.117) | Linux | answered (platform); the guest's EOM produces no exit, so the monitor retries a refused post on a 10 ms timer (`OUTBOX_RETRY`) | yes (`post to vp N failed: HResult(-1070268391)` benign retry, `AGENTS.md`) | none |
| M19 | `SINT0` to `SINT15` | 0x40000090 + n; reset 0x10000 (masked); bits: vector 7:0, mask 16, AutoEOI 17, polling 18 | `[crate]` msr.rs (TLFS 6.0b 11.8 pp.116-117), `[obs]` (`winhvr.sys` writes SINT n at 0x40000090 + n); `[hdr]` `WHvRegisterSint0..15` | Linux VMBus uses SINT 2 (`vm.rs` `SINT` = 2) | answered (platform) | yes for SINT2 on VP 0 (every Linux run); the other SINTs and VP 1 are not recorded | none |
| M20 | `STIMER0_CONFIG`/`COUNT` to `STIMER3` | 0x400000B0 + 2n and + 1; expiry is a message of type 0x80000010 | `[crate]` msr.rs (TLFS 6.0b 12.1-12.5 pp.133-138), synic.rs `MESSAGE_TYPE_TIMER_EXPIRED` | Linux clock event device: unconfirmed (from memory). Windows: unconfirmed | answered (platform) as far as the mask goes: bits 5 and 22 set; **no hvworker code**; `[hdr]` has no register name for them | no. No `0x4000_00B0` access appears in any report, which means WHP served it or the guest never wrote it; the guest log line for the clock event device is not recorded | G4; the roadmap row `hv.stimer` assumes the monitor must model it, which the platform may make unnecessary |
| M21 | `HV_X64_MSR_GUEST_IDLE` | 0x400000F0 (unconfirmed (from memory)) | none | unconfirmed | answered (platform): bit 10 set | no | none |
| M22 | `HV_X64_MSR_STATS_*`, debug and other 0x4000_0xxx MSRs a Windows guest may read | not enumerated | none (`msr.rs` leaves them out) | Windows: unconfirmed | unmodelled; WHP's answer, or `#GP` through the catch-all (counted) | no | read the TLFS copy for the full list, then compare with a Windows boot report (R9) |

## 4. Hypercalls

| ID | Item | Code / form | Source | Who needs it | hvworker today | Real-guest run? | Gap / work |
|---|---|---|---|---|---|---|---|
| H01 | `HvPostMessage`, slow form | 0x005C; RCX control, RDX input GPA; input: connection id u32 at +0, type u32 at +8, size u32 at +0xC, payload from +0x10, at most 240 bytes | `[crate]` hypercall.rs (TLFS 6.0b 11.11 pp.128-132) and `[obs]` (`winhvr.sys` `WinHvPostMessage2`) | Linux VMBus (every channel message); Windows guest uses connection id 1 on SINT 2 (`[obs]`, not run) | answered (monitor): `hypercall.rs::post_message`, replies come from `hvworker_vmbus::Host` | yes: every Linux run (`hypercalls 14 of 2 codes`, regression 2a); tests `a_slow_post_message_reaches_the_host_and_the_replies_come_back`, `a_declared_size_over_240_is_cut_to_the_slot` | none |
| H02 | `HvPostMessage`, fast form | 0x005C with bit 16 | `[crate]` hypercall.rs `INPUT_FAST` | unconfirmed whether any guest issues it | stubbed: success, no effect (`hypercall.rs`: `HV_POST_MESSAGE if fast => Effect::None`); test `a_fast_post_message_and_an_unreadable_page_do_nothing_but_succeed` | no | a real guest that sent it would believe the message was delivered. Decide: refuse it or implement it |
| H03 | `HvSignalEvent`, fast form | 0x005D, connection id in RDX | `[crate]` hypercall.rs (TLFS 6.0b 11.11), `[obs]` (`winhvr.sys` issues it fast) | Linux VMBus: one per IC reply (RDX = 0x11, 0x12 in the test) | answered (monitor): `Effect::SignalEvent`; test `a_fast_signal_event_takes_the_connection_id_from_rdx` | yes (`hvworker-sys/tests/hypercall.rs`; `hvworker-vm/tests/linux.rs` asserts `hypercalls(0x5d)`) | none |
| H04 | `HvSignalEvent`, slow form | 0x005D, connection id at +0 of the input page | same | unconfirmed | answered (monitor); test `a_slow_signal_event_reads_the_connection_id_from_the_input_page` | no (unit test only) | none |
| H05 | `HvCallCreatePort` | 0x0095 | `[crate]` hypercall.rs ("Learn page per the TLFS notes"), `[obs]` (`WinHvCreatePort`) | host-side call in `winhvr.sys`; a guest is unlikely to issue it: unconfirmed | refused: status 0x0002 (`STATUS_INVALID_HYPERCALL_CODE`); test `an_unknown_call_is_answered_invalid_hypercall_code_and_logged` | no | none |
| H06 | `HvCallConnectPort` | 0x0096 (the TLFS PDF text is garbled; Learn says 0x0096 per the notes) | same | same | refused (0x0002) | no | none |
| H07 | `HvCallPostMessageDirect` | 0x00C1 | `[crate]` hypercall.rs, `[obs]` | unconfirmed | refused (0x0002) | no | none |
| H08 | Any other call: flush address space and list, `NotifyLongSpinWait`, send IPI, retarget device interrupt, and the rep calls | codes not recorded (from memory only; omitted on purpose) | `[crate]` hypercall.rs `TODO(src)`: the codes of those calls and the status values other than 0x0002 are not in the notes | Linux: none issued in the boots recorded (14 calls of 2 codes). Windows: unconfirmed | refused (0x0002 for every code outside 0x5C and 0x5D; first 16 logged) | yes for Linux, by absence | G7: the Windows set |
| H09 | Hypercall status values | success 0; 0x0002 used for "invalid hypercall code" | `[crate]` hypercall.rs: HVREQ calls 0x02 "invalid hypercall code" in a comment and `HV_STATUS_NOT_IMPLEMENTED` in prose; the numeric values of the other statuses are `TODO(src)` | unconfirmed | answered (monitor) | partly | read the status table from the TLFS copy |
| H10 | Exit plumbing: `HypercallExit` and `UnknownSynicConnection` | `ExtendedVmExits` bits 5 and 10; `X64MsrExit` bit 1 | `[hdr]` `WinHvPlatformDefs.h:1488-1509` | the monitor | answered (monitor) | yes | none |

## 5. What the Linux guest asked for and got `#GP` or zero

These are **not Hyper-V MSRs**: every index below is in the `0xC001_xxxx` range, outside the `0x4000_00xx` range of `crates/hvworker-hv/src/msr.rs`.
Their names and meanings are from the Linux kernel's names as remembered (`docs/boot-log-notes.md` source-status paragraph, `crates/hvworker-vm/src/msr.rs`
module comment) and are **AMD-specific, unconfirmed**: no AMD document is in the catalogue. The kernel is the host's WSL2 6.6.87.2 on an AMD Ryzen 9 9950X3D host.

| ID | MSR | Name (kernel, from memory) | What the guest did, and what it got | Source and run | hvworker today |
|---|---|---|---|---|---|
| A01 | 0xC0010140 | OSVW_ID_LENGTH | `rdmsr` in `early_init_amd`: first run `#GP` (`unchecked MSR access error`); now 0 | `boot-log-notes.md` A; `msr::tests` (`the_table_decides_every_listed_access_and_nothing_else`); `boot-fix-5.log`, regression 2a (`r2` to `r3`) | answered (monitor): `Rule::ReadZero`, listed in the action list |
| A02 | 0xC001001F | NB_CFG | `wrmsr` of bit 46 and a `rdmsr` in `amd_bus_cpu_online`: the platform answered the read 0 and faulted the write | same | answered (monitor): a per-processor register, reset 0; reached through the catch-all because the action list refuses it (setup fails 0xC0350006) |
| A03 | 0xC0010015 | HWCR | `rdmsr`, warning `[Firmware Bug]: TSC doesn't count with P0 frequency!` while bit 24 was clear | `boot-log-notes.md` B | answered (monitor): per-processor register, reset with bit 24 set |
| A04 | 0xC0010000 | unconfirmed (the kernel's first K7 event-select register, from memory) | `rdmsr` x1; `#GP` under policy `fault`, the guest tolerated it. Under `read-zero-write-ignore` it read 0 | regression 3 item 4, 5.2 row c | faulted (default policy) or answered 0 (`--unknown-msr read-zero-write-ignore`) |
| A05 | 0xC0011029 | unconfirmed (from memory: an AMD decode-configuration register) | `rdmsr` x2 (1 vCPU) or x3 (2 vCPUs): `#GP`, tolerated; under the lenient policy also `wrmsr` x2 | same; `docs/graphics-plan.md` row 2 saw the same index end a run when another agent's handler had no row for it | faulted or answered 0 / write dropped |
| A06 | 0xC0010001, 0xC0010002, 0xC0010003, 0xC0010007 | unconfirmed | `rdmsr` of each, and `wrmsr` 0xC0010007 once: **seen only under `read-zero-write-ignore`**, because the guest's probing continued after the first answer instead of stopping at the `#GP`. Their meaning was "not looked up in a source" (regression 5.2 row c) | regression 5.2 row c | answered 0 / dropped under the lenient policy; they never occur under `fault` |

Observation on the policy: the lenient option changes what the guest does next (12 accesses against 4), so a Windows guest's behaviour under either
policy cannot be predicted from these runs. The owner's decision on the policy and on gating by CPU vendor is open (`AGENTS.md`).

No Hyper-V synthetic MSR appeared in any report line, so **the Linux guest has not been refused any `0x4000_00xx` MSR in a recorded run**; what it did not get was
the absent features of C14 and C16 (the TSC page and the frequency MSRs), which it was told about by clear bits and so never asked for.

## 6. The Windows time-sync rung: what exists and what is missing

The rung is `R1` to `R3` and `R9` of `docs/windows-guest-services-plan.md` section 8 and U3, U4 and U15 to U18 of `docs/windows-guest-plan.md`. Everything about
what Windows does is **unconfirmed**; the rows below say what hvworker offers it.

| Piece | State today | Citation | Gap |
|---|---|---|---|
| IC time-sync sample | The monitor sends a fixed sample: parent time `134_100_000_000_000_000` (a constant), reference time 0, flags 1, leap 0, stratum 1 (`crates/hvworker-vm/src/services.rs:369-371`, also `hvworker-sys/tests/linux.rs:624`). Linux answered status 0, flags 5 (`ROADMAP ic.guestcheck`). `hvworker_hv::ic::timesync` has a `ClockSource` trait and a `SystemClock`; the monitor does not use them yet | `crates/hvworker-hv/src/ic/timesync.rs` (header comment: layout "from memory of the public Linux headers") | R1: the field meanings and the time base are unconfirmed (U3); Windows' accepted versions unconfirmed (U4) |
| Reference time source (the guest reads `TIME_REF_COUNT`) | Served by WHP (M06). The platform's `WHvPartitionPropertyCodeReferenceTime` (0x100B, `[hdr]` `WinHvPlatformDefs.h:2237`) is **not used** by any hvworker crate (a search of `crates/` finds no use) and its meaning is not read | `[hdr]` | decide whether the IC sample's reference time should equal the MSR's value, and what base WHP uses |
| Reference TSC page | not offered (mask bit 9, C14, M07). `[hdr]` has the register names so WHP can serve it | `[hdr]` :304-305 | G3 |
| Frequency MSRs | not offered (mask bit 11, C16, M08, M09). The host can read `processor_clock_frequency()` and `interrupt_clock_frequency()` (`hvworker-sys/src/capabilities.rs:368,377`; the header gives no unit), and has a partition property `ProcessorClockFrequency` (0x1007) and `InterruptClockFrequency` (0x1008); neither is set. Whether setting the mask bit makes WHP serve the MSRs and with which values is untested | `[hdr]` :1404-1406, :2231-2233 | G2 |
| STIMER0 to 3 | Offered by mask bits 5 and 22; no model; untested (M20) | `[hdr]`, `docs/windows-guest-plan.md` section 4 | G4 |
| Local APIC timer, TSC deadline | WHP's emulation (`LocalApicEmulationMode` 1). The CPUID bit for TSC-deadline and TSC invariance have not been read from a guest (C29) | `docs/windows-guest-plan.md` section 4, U16 | read the bits |
| Guest TSC handling | Linux reported `tsc: Marking TSC unstable due to running on Hyper-V` and `Fast TSC calibration failed`, and used the command-line values (`boot-log-notes.md` G) | same | a Windows guest has no command line; what it does without frequency MSRs is unknown (U15) |
| Other 0x4000_00xx MSRs Windows may read | unknown set (M22) | `docs/windows-vmbus-needs.md` section 2 | compare with the first Windows boot report |

## 7. Counts

Counted by script over the rows of sections 2 to 4 (the first word of the "hvworker today" column; section 5 rows are listed separately).

| hvworker today | Section 2 (CPUID, 29 rows) | Section 3 (MSRs, 22 rows) | Section 4 (hypercalls, 10 rows) | Total (61) |
|---|---|---|---|---|
| answered (platform) | 18 | 17 | 0 | 35 |
| answered (monitor) | 2 | 0 | 5 | 7 |
| not offered | 6 | 4 | 0 | 10 |
| unmodelled | 3 | 1 | 0 | 4 |
| refused | 0 | 0 | 4 | 4 |
| stubbed | 0 | 0 | 1 | 1 |
| faulted | 0 | 0 | 0 | 0 |

"Real-guest run?" over the same 61 rows: see the column; no row has a Windows run, and the rows marked `yes` are Linux only. A row of "not offered" counts as `yes` only where the missing feature is what the recorded guest ran without (C14, C16, M07 to M09).

Section 5 has 6 rows: 3 answered (monitor), and 3 that are `faulted` under the default policy (A04, A05) or only seen under the lenient one (A06).

## 8. Gaps, ranked

Rank is by what it blocks first, then by cost. Each gap is a work item for a row of `ROADMAP.md`; none is started here.

| Rank | Gap | Why it ranks here | First step (none needs a partition except where said) |
|---|---|---|---|
| G1 | **The full leaf and MSR table is read only second-hand.** The TLFS 6.0b notes are outside the repository; the indices of M04 to M13, M21, M22 are unconfirmed (from memory), and the values of C04, C05 EBX, C21, C22, C23 and C24 are unrecorded | every other row depends on it, and `hv.freqmsr` forbids numbers from memory | read the local TLFS 6.0b copy (`docs/sources.md` S10) and fill the index column; add the page numbers a reader can check |
| G2 | **Frequency MSRs not offered** (mask bit 11): Linux needs `tsc_early_khz` and `lpj` on the command line, and a Windows guest has none | the only workaround recorded for a recorded failure; one mask bit and a boot to try | owner's word for one ignored boot with bit 11 set; expect the leaf 3 EDX bit 8 to appear and `tsc_early_khz` to be unnecessary (the before and after log of `architecture-review` item 3) |
| G3 | **Reference TSC page not offered** (mask bit 9) | Windows time keeping and the Linux fast clocksource may need it: unconfirmed | same boot, bit 9 added; compare the clocksource name |
| G4 | **STIMER untested, possibly platform-served.** The roadmap row `hv.stimer` is written as if the monitor must model STIMER; the evidence in this repository (no `0x4000_00B0` access ever reported, `msr` catch-all on) fits the platform serving it | avoids building a model the platform already has | a one-vCPU ignored test: write STIMER0_CONFIG and COUNT, read the SIMP slot for a type 0x80000010 message; owner's word |
| G5 | **IC time-sample content is constant** (parent time fixed, reference time 0) and its layout is unconfirmed (U3, U4) | a Windows guest that follows the sample will set its clock to a constant | R0/R1 of the services plan: read the guest-side binaries; then wire `SystemClock` |
| G6 | **Leaf 3 EBX and the post/signal privileges** unrecorded; `SignalEvents` (mask bit 29) clear while HvSignalEvent works | a Windows guest that checks the privilege before calling would not call | record EBX; decide whether to set bits 29 and the post-message privilege |
| G7 | **Hypercalls beyond 0x5C and 0x5D are all refused** with 0x0002, and the fast `HvPostMessage` is a silent success | Linux issues none of the others (14 calls of 2 codes); Windows unknown | first Windows boot report (R9); until then decide on H02 |
| G8 | **Mask bits 10 and 22 are set but undocumented in the repository's comments;** direct-mode timers are not visible in the recorded leaf 3 EDX | a documentation gap with a small behavioural question behind it | name the bits in `vm.rs`, `docs/smp-plan.md` section 4 and `docs/windows-guest-plan.md` section 4 (the coordinator's merge; this file edits none of them) |
| G9 | **Docs say `minimal_leaf` provides the guest's leaves; it does not** | misleads a reader about where to change a leaf | correct `docs/windows-guest-plan.md` section 4 |
| G10 | **Leaves 0x40000007 and up and the nested-virtualization leaves** | Linux probes some; their layout is `TODO(src)` | record the max leaf; read the TLFS copy |
| G11 | **The unknown-MSR policy** (fault or read-zero) and vendor gating is an open owner decision | a Windows guest may probe other MSRs than Linux; the Linux guest probed 6 more under the lenient policy | the owner's decision; not taken here |

## 9. What could not be confirmed

- **The TLFS 6.0b and HVREQ text.** Their notes are outside the repository (`docs/sources.md` S10: "findings in the shared notes folder, files `hvworker-src-*.md`") and were not read for this note. Every `[crate]` citation is second-hand, and the page numbers were never checked against the PDF (`hvworker-hv/src/lib.rs` header).
- **No catalogue ref exists** for any row: the `primarysource` catalogue holds no TLFS, VMBus or hypervisor-interface document (`docs/windows-vmbus-needs.md` section 1).
- **Every Hyper-V index marked `unconfirmed (from memory)`** (M04, M05, M07 to M13, M21) and the decode of leaf 3 EDX and leaf 4 EAX (C06, C21).
- **Which MSRs the Linux guest actually wrote or read among the Hyper-V ones.** The report counts only the MSRs that came to the monitor, so the matrix's "read by Linux" column is an inference from absence for every `0x4000_00xx` MSR (section 1, item 2). A full list needs a CPUID/MSR trace, which needs the owner's word to run a partition (`AGENTS.md`).
- **The raw values of leaves 0x40000000 to 0x40000006 for the current mask.** The recorded values are those of the first boots (`feas.synic`, `guest.linux`): EAX 0x47f, hints 0x228, misc 0x60030.
- **What a Windows guest reads or requires.** No row has a Windows run. `[obs]` rows are the Windows binaries' own code on the host side only.
- **The AMD MSR meanings (A01 to A06).** No AMD document is in the catalogue.
- **Whether WHP serves STIMER, the frequency MSRs and the TSC page when their bits are set, and with what values.** Not run.
- **A DirectSyntheticTimers effect.** The bit is set in the mask; its effect on leaf 3 EDX was not seen.
