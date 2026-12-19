# APIC id and topology notes: why CPU 1 landed in its own package

Research only, written 2026-12-19. No partition was created and no guest was run for this note. Tags: [R] read in a file of this
repository or in the Windows SDK header this session; [U] unconfirmed (Linux-kernel behaviour from memory, or WHP behaviour that
only a run can show); [I] inference from [R] facts.

Header paths below are `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\WinHvPlatformDefs.h` (`Defs`) and
`WinHvPlatform.h` (`Plat`) in the same directory.

## 1. What the log says [R]

Log: `D:\temp\claude\s\783438191693\scratchpad\smp1.log`, kernel `6.6.87.2-microsoft-standard-WSL2` (line 122).

- Line 188: `smpboot: Allowing 2 CPUs, 0 hotplug CPUs` (the MADT was read; both local APICs enabled).
- Line 233: `Hyper-V: Using enlightened APIC (xapic mode)`.
- Line 269: `smpboot: CPU0: AMD Ryzen 9 9950X3D 16-Core Processor (family: 0x1a ...)`. The guest sees the host's model string and an AMD
  vendor, so leaf 0 and leaves 0x8000_0002..4 are host-derived.
- Line 281: `smpboot: CPU 1 Converting physical 0 to logical die 1` (CPU 1's own early timestamp, 0.020541).
- Line 283: `smpboot: Max logical packages: 2`.
- Lines 127 and 299: unchecked RDMSR 0xc0010140 and WRMSR 0xc001001f, unrelated to topology.
- There is no `Max logical dies` line and no `Converting physical N to logical package M` line in the log.

## 2. How the kernel is believed to compute this [U]

The kernel source was not read (the `primarysource` server has no Linux documentation; the WSL kernel at
`C:\Program Files\WSL\tools\kernel` is a compressed image, a search of its raw bytes for the message strings found nothing, so the
strings cannot be confirmed from it). From memory of 6.6 (all [U]):

- Each CPU gets `initial_apicid` from CPUID leaf 1 EBX[31:24] (8 bits), or from leaf 0xB/0x1F EDX (full x2APIC id) when the kernel
  uses the extended topology leaves. The MADT APIC id is used to address IPIs, not to derive the package.
- The physical package id is `initial_apicid >> shift`. The shift comes from: leaf 0xB (or 0x1F) level shifts when present; else,
  on AMD with TOPOEXT (leaf 0x8000_0001 ECX bit 22), leaf 0x8000_001E and leaf 0x8000_0008 ECX (NC in bits 7:0, ApicIdSize in bits
  15:12); else the legacy `detect_ht` path: leaf 1 EDX bit 28 (HTT) and EBX[23:16] (logical processor count). When none of these
  says "more than one logical processor per package", the shift is 0 and the package id equals the initial APIC id.
- `topology_update_die_map` prints "Converting physical D to logical die L" when it assigns a new logical die number L that differs
  from the physical die id D. A CPU is matched to an earlier die only if both the die id and the physical package id agree. The
  logical die counter is global, not per package.

[I] Reading the log against that: CPU 1 has die id 0 (printed "physical 0"), but did not match CPU 0's die, so its package id differs
from CPU 0's; `Max logical packages: 2` says the same thing. CPU 1 took logical die number 1, which differs from 0, hence the
message. The absence of a "Converting physical to logical package" line fits CPU 1 having physical package id 1 mapped to logical
package 1 (no conversion needed). That is exactly what `package id = initial APIC id >> 0` gives with APIC ids 0 and 1.

So the observable is consistent with: **the guest's topology leaves tell the kernel that a package holds one logical processor, while
the two VPs have APIC ids 0 and 1.** Each VP is then its own single-CPU package.

## 3. What hvworker does with CPUID [R]

- `crates/hvworker-hv/src/cpuid.rs` only builds the Hyper-V leaves 0x4000_0000..0x4000_0005 (`minimal_leaf`, line 108 onward) and
  constants. It has nothing for leaf 1, 0xB, 0x1F, 0x8000_0008 or 0x8000_001E, and its doc says it does not set the
  hypervisor-present bit in leaf 1.
- No code in `crates/` handles a CPUID exit or sets a CPUID property. A search for `cpuid`, `CpuidResultList`, `InitialApicId`,
  `ApicId`, `0x200C` and `0x3002` finds only `hvworker-hv/src/cpuid.rs`, the test `hvworker-sys/tests/cpuid.rs` and `docs/`.
- `crates/hvworker-vm/src/vm.rs:34-44` and `:1008-1026`: partition properties set are `ProcessorCount` (0x1fff, count = `cpus`),
  `LocalApicEmulationMode` (0x1005, value 1 = xApic), `SyntheticProcessorFeaturesBanks` (0x100C, mask 0x0040_05ff) and
  `ExtendedVmExits` (0x1, `EXITS` = bits 5 and 10: hypercall and unknown SynIC connection). CPUID exit is bit 0 and is **not**
  requested (`Defs:1488`), so WHP answers every CPUID itself. No per-VP register is written except VP 0's boot registers
  (`vm.rs:1036-1054`).
- `crates/hvworker-sys/src/run.rs:398` has `set_property_raw`; `:432` `create_vp` passes flags 0 to `WHvCreateVirtualProcessor`;
  `:500` `get_registers`. There is no wrapper for `WHvGetVirtualProcessorCpuidOutput` yet.

[I] Conclusion: the topology leaves the guest saw are whatever WHP produced for a partition with `ProcessorCount` 2. The
repository never touches them.

## 4. What the WHP headers offer [R]

- `Defs:133` `WHvX64RegisterInitialApicId = 0x0000200C` (listed under "X64 MSRs") and `Defs:231` `WHvX64RegisterApicId = 0x00003002`
  (under "APIC state", comment at `:230` says also reachable through `WHv(Get/Set)VirtualProcessorInterruptControllerState`).
  A search for "ApicId" in `Defs` finds only those two lines. Neither is documented as read-only or writable in the header, and
  there is no partition property or `WHV_VIRTUAL_PROCESSOR_PROPERTY` code for an APIC id: the only VP property is
  `WHvVirtualProcessorPropertyCodeNumaNode` (`Defs:4239-4253`; `Plat:154-169` for `WHvCreateVirtualProcessor2`).
- `Defs:2227` `WHvPartitionPropertyCodeCpuidResultList = 0x1004`, element `WHV_X64_CPUID_RESULT { Function; Reserved[3]; Eax; Ebx; Ecx;
  Edx }` (32 bytes, `Defs:2610-2622`). No VP and no sub-leaf selector, so it cannot give a per-VP APIC id.
- `Defs:2240` `WHvPartitionPropertyCodeCpuidResultList2 = 0x100D`, element `WHV_X64_CPUID_RESULT2 { Function; Index; VpIndex; Flags;
  WHV_CPUID_OUTPUT Output; WHV_CPUID_OUTPUT Mask }` (48 bytes, `Defs:2645-2655`), flags `WHvX64CpuidResult2FlagSubleafSpecific = 1`
  and `WHvX64CpuidResult2FlagVpSpecific = 2` (`Defs:2624-2627`). The union member is `CpuidResultList2[1]` (`Defs:2786`). The header
  does not say what `Mask` means [U]; the natural reading is "the bits of `Output` that replace the default result", which needs a
  run to confirm (leaf 1 EBX would otherwise be all-or-nothing and `VpSpecific` would be pointless for the APIC id byte).
- `Defs:2226` `WHvPartitionPropertyCodeCpuidExitList = 0x1003`: leaves to exit on. `Defs:1488` extended-exit bit 0 `X64CpuidExit`,
  context `WHV_X64_CPUID_ACCESS_CONTEXT { Rax; Rcx; Rdx; Rbx; DefaultResultRax; DefaultResultRcx; DefaultResultRdx; DefaultResultRbx }`
  (`Defs:3014-3025`): the host sees WHP's default and can substitute its own, per VP, at the cost of an exit per CPUID.
- `Plat:644-650` `WHvGetVirtualProcessorCpuidOutput(Partition, VpIndex, Eax, Ecx, WHV_CPUID_OUTPUT*)` (`Defs:2632-2638`): reads
  what the partition would return for a leaf and sub-leaf on a given VP, without running guest code. Presence is checked with
  `IsWHvGetVirtualProcessorCpuidOutputPresent` (`Plat:1136`). Whether it needs the VP to exist or to have run is [U].
- `Defs:2221` and `:2567`, `:2775`: `WHvPartitionPropertyCodeDisableSmt = 0xd`, a `BOOL`. Not used by hvworker. Its effect on
  leaves 1/0xB/0x8000_001E is [U]; worth reading with `WHvGetVirtualProcessorCpuidOutput` before and after, because a partition that
  WHP lays out as SMT pairs would put VPs 0 and 1 in one package.

## 5. Does the MADT agree with WHP? [R] / [U]

- The MADT (`crates/hvworker-boot/src/acpi.rs:386-401`, function `madt`) writes one type-0 Processor Local APIC entry per CPU with
  ACPI processor UID = index and APIC id = index (`:395-396`), flags Enabled, local APIC address 0xFEE0_0000 (`:55`). There is no
  x2APIC entry (type 9). The unit test is at `acpi.rs:565`.
- What WHP gives each VP as APIC id is **not recorded anywhere** in this repository: no register read of 0x200C or 0x3002 has been
  made (the plan, `docs/smp-plan.md` section 2 "Per-VP APIC id", lists it as the first check and it was not done before the run).
- [I] The MADT and WHP agree at least on the identifiers that matter for delivery: the AP was started by INIT/SIPI to the id the
  MADT lists, and it ran (`smp: Brought up 1 node, 2 CPUs`). If WHP's APIC ids were not 0 and 1 the SIPI would not have reached
  VP 1 [U: the enlightened xAPIC ICR path goes through WHP's emulated APIC either way]. A matching MADT is therefore likely, but the
  topology problem is separate: it is about the leaves, not about delivery.
- [U] A second possibility is that WHP reports an `initial_apicid` in leaf 1 EBX[31:24] that disagrees with the register
  `InitialApicId`; that would break `Max logical packages` arithmetic differently (e.g. both CPUs read id 0). The log is
  inconsistent with two identical ids, because the kernel would then match CPU 1 to CPU 0's package and print nothing. So an
  identical-id explanation is unlikely [I].

## 6. Hypothesis ranking

1. **Most likely: the topology leaves present one logical processor per package (no HTT, no extended topology, NC = 0), so the
   package id is the APIC id.** WHP's own CPUID emulation for a two-VP partition does not describe the VPs as siblings of one package.
   Evidence: both log lines [I]; the AMD host and the absence of anything in hvworker that touches leaf 1/0xB/0x8000_0008 [R]. Cheap
   to confirm: read leaves for each VP (section 8, step 1).
2. **Leaf 0xB/0x1F or 0x8000_001E present but inconsistent between VPs** (for example the x2APIC id in EDX not equal to VP index, or
   a level shift too small). Same visible symptom, different fix. Same read of the leaves separates it from 1.
3. **WHP's APIC ids are not 0 and 1** (for example VP index scaled by a threads-per-core factor). Ruled down by the successful
   SIPI to MADT id 1 [I], not ruled out for leaf 1 EBX[31:24] versus the register. Confirm with `InitialApicId` and `ApicId` reads.
4. **The kernel's AMD-specific logic differs from the generic account in section 2** (for example 6.6 reading
   `0x8000_001E` node/die ids so that `die_id` is not 0 for CPU 1). The log prints "physical 0" so the die id read as 0 on CPU 1;
   this is the least likely cause of a *different package* but cannot be excluded without the source [U].

## 7. Smallest fix

Cosmetic first: the guest ran, heartbeat and time sync passed (`docs/smp-plan.md` line 307 onward). Nothing in hvworker depends on
the package id. Fixing it matters for scheduler domains, `lscpu`, cache sharing and future work that assumes one package; it is
not a correctness blocker for the current Hyper-V VMBus/SynIC path. If the owner wants it fixed, in order of increasing cost:

1. **Do nothing but record it.** Cost zero; the log line stays.
2. **Set per-VP CPUID results at partition setup** (preferred if step 1 of the test plan shows hypothesis 1 or 2): before
   `Partition::setup`, `set_property_raw(0x0000_100D, bytes)` where `bytes` is an array of `WHV_X64_CPUID_RESULT2` (48 bytes each,
   `Defs:2645-2655`). Per VP v in 0..cpus, `Flags = VpSpecific (2)` unless the entry is the same for all VPs:
   - leaf 1 (Index ignored): EDX bit 28 (HTT) set; EBX[23:16] = `cpus` rounded up to a power of two (the architectural field is the
     maximum addressable logical processor count), EBX[31:24] = v (the 8-bit initial APIC id). Output/Mask limited to those bits.
   - leaf 0x8000_0008: ECX[7:0] = `cpus - 1` (NC), ECX[15:12] = ceil(log2 `cpus`) (ApicIdSize).
   - leaf 0xB sub-leaf 0 (SMT level, `SubleafSpecific` 1 | `VpSpecific` 2): EAX = 0 shift, EBX = 1, ECX = 0x100 | 0; EDX = v. Sub-leaf 1
     (core level): EAX = ceil(log2 `cpus`), EBX = `cpus`, ECX = 0x200 | 1; EDX = v. Sub-leaf 2: terminator (ECX type 0). Only if the
     leaves exist at all and 0xB is advertised (leaf 0 EAX >= 0xB); do not add leaf 0x1F unless leaf 0 EAX is >= 0x1F.
   - On this AMD host also check leaf 0x8000_001E (EAX extended APIC id = v; EBX threads per core minus 1 in 15:8, core id in 7:0;
     ECX node id) and leaf 0x8000_0001 ECX bit 22 TOPOEXT, because the kernel is believed to prefer them on AMD [U].
   Where: a new function in `crates/hvworker-hv/src/cpuid.rs` (pure, unit-testable) that builds the `Vec<[u8;48]>`, called from
   `crates/hvworker-vm/src/vm.rs` next to `LOCAL_APIC_EMULATION_MODE` at about line 1019, with a new constant
   `CPUID_RESULT_LIST_2: u32 = 0x0000_100D`. No new `unsafe`: `set_property_raw` already exists in `hvworker-sys`.
3. **Set `InitialApicId` per VP before first run** (only if step 1 shows hypothesis 3): `Run::set_registers(vp,
   &[(0x0000_200C, RegisterValue::from_u64(vp as u64))])` right after the `create_vp` loop at `vm.rs:1030`. Whether the register is
   writable on WHP is [U] (the header gives no direction). If it is writable and the MADT is changed to match, keep the MADT as
   the source of truth: change `acpi.rs:395-396` rather than inventing ids.
4. **CPUID exits** (`X64CpuidExit`, bit 0 of `EXITS`, `vm.rs:41`): answer leaves 1, 0xB, 0x8000_0008, 0x8000_001E per VP in the exit
   handler using `DefaultResult*` plus overrides. Largest change (a new exit arm in the run loop, an exit per CPUID, hot during early
   kernel boot) and it needs the exit mask changed together with `hvworker-sys/src/run.rs` context decoding. Use only if step 2 is
   refused by WHP.

Ordering note: `WHvPartitionPropertyCodeCpuidResultList2` is a property set **before** `WHvSetupPartition`, like
`ProcessorCount` (Setting `ProcessorCount` twice returned E_INVALIDARG per `docs/smp-plan.md`; the same may hold for a list [U]).

## 8. Test plan for the main session

All of these create a partition; run them only with the owner's go-ahead for partitions (given in chat on 2026-12-19 per
`docs/smp-plan.md`). None needs the kernel.

1. **Read, do not change.** A new `#[ignore]` test in `crates/hvworker-sys/tests/` (model: `tests/cpuid.rs`, which already stores
   leaf results from a real-mode guest). Create the partition with `ProcessorCount` 2 and the same properties as `vm.rs:1015-1026`,
   `setup`, `create_vp(0)`, `create_vp(1)`, then for VP in {0,1} read registers 0x200C (`InitialApicId`) and 0x3002 (`ApicId`) with
   `get_registers`, and, if `WHvGetVirtualProcessorCpuidOutput` loads (wrapper to be added in `hvworker-sys/src/lib.rs` ffi block),
   print leaves: 0x0, 0x1, 0x4 (sub-leaves 0..3), 0xB (sub-leaves 0..3), 0x1F (0..3), 0x8000_0001, 0x8000_0008, 0x8000_001E.
   Alternative without a new wrapper: a guest real-mode program like `tests/cpuid.rs` that runs `cpuid` per VP and stores the results
   at distinct addresses; this needs the two VPs run, so it costs a run loop for VP 1 (use the INIT/SIPI-free approach: give VP 1
   its own `rip` at the start of a second code page). Record the table in `docs/smp-plan.md` with the date.
2. **Decide between hypotheses 1 to 3** from that table: HTT bit, EBX[23:16], EBX[31:24], NC and ApicIdSize, 0xB level shifts, EDX of
   0xB, and whether `InitialApicId` equals `ApicId` equals VP index equals the MADT id.
3. **Apply the smallest fix** (section 7 step 2 or 3), then repeat step 1: expect EBX[31:24] = VP index per VP and consistent shifts.
   A negative result (WHP rejects the property, or ignores `Mask`) is itself a recorded finding.
4. **One full two-CPU boot** (`HVWORKER_CPUS=2`, the existing `crates/hvworker-sys/tests/linux.rs`, same command line as the first
   run): expect no `Converting physical ... to logical die` line and `Max logical packages: 1`. Also look for `lscpu`-equivalent
   evidence: the guest has no shell, so use `smpboot` lines and, if the initramfs allows, `/sys/devices/system/cpu/cpu1/topology/
   physical_package_id` (0 expected) written to the serial port. Assertions of the existing test (heartbeat, time sync) must still
   hold, and the VP 1 exit count must stay comparable to the 436 recorded.
5. **Regression on one CPU:** `HVWORKER_CPUS=1` must still print no topology messages and pass; the override list must be omitted
   or harmless for `cpus == 1`.

## 9. Unconfirmed items

- All Linux 6.6 behaviour in section 2 (leaf use order, the `topology_update_die_map` condition, the `Converting physical` message
  text conditions, whether AMD uses 0x8000_001E for the package id): recalled, not read. Source to read: `arch/x86/kernel/smpboot.c`,
  `arch/x86/kernel/cpu/common.c` (`detect_ht`), `arch/x86/kernel/cpu/amd.c`, `arch/x86/kernel/cpu/topology.c` in the 6.6.87 tree.
- What WHP returns per VP for every topology leaf and for `InitialApicId`/`ApicId` (never read).
- Whether `InitialApicId` is writable before first run on WHP.
- The meaning of `WHV_X64_CPUID_RESULT2.Mask`, and whether the list can be set before `WHvSetupPartition` on this build
  (10.0.26100.10248 per the guest log line 232), and whether it is accepted together with the synthetic feature banks.
- Whether `WHvPartitionPropertyCodeDisableSmt` changes the leaves.
- That the cause is WHP's leaves rather than anything the monitor did: there is no recorded run with one VP that prints leaf 1 EBX.

## 10. Measured on 2026-12-19: leaves, decision, result

Tags as above; everything here is [R] as a recorded run unless marked. Host: AMD Ryzen 9 9950X3D, WHP build 10.0.26100. Test:
`crates/hvworker-sys/tests/apic.rs` (`cargo test -p hvworker-sys --test apic -- --ignored --nocapture`; log
`D:\temp\claude\s\783438191693\scratchpad\apic.log`). One partition, 2 VPs, xApic mode, no memory mapped, no guest code run, read
through the new `Partition::cpuid_output` (`WHvGetVirtualProcessorCpuidOutput`, works after `create_vp`).

Registers: VP 0: `InitialApicId` (0x200C) = 0, `ApicId` (0x3002) = 0. VP 1: both = 1. Hypothesis 3 is ruled out.

| Leaf | VP 0 | VP 1 |
|---|---|---|
| 0x0 | eax 0xd, "AuthenticAMD" | same |
| 0x1 | eax 00b40f40, ebx **00000800**, ecx 76d83203, edx 078bfbff | ebx **01000800**, rest same |
| 0x4 (0..3), 0xB (0..3), 0x1F (0..3) | all zero | all zero |
| 0x8000_0001 | ecx 004003f3 (TOPOEXT bit 22 set), edx 2fd3fbff | same |
| 0x8000_0008 | eax 3030, ebx 60020015, ecx **00000000**, edx 00010000 | same |
| 0x8000_001E | eax **0**, ebx 0, ecx 0, edx 0 | eax **1**, ebx 0, ecx 0, edx 0 |

Reading: leaf 1 EBX[31:24] is the VP index; but EDX bit 28 (HTT) is clear and EBX[23:16] = 0; leaf 0x8000_0008 has NC = 0 and
ApicIdSize = 0; leaf 0xB and 0x1F are all zero (leaf 0 max is 0xd, so 0xB is in range but empty); leaf 0x8000_001E reports the
extended APIC id (EAX) but core id 0 and 1 thread per core on both. Nothing tells a guest that more than one logical processor
shares a package, so package id = APIC id. **Hypothesis 1 is confirmed** (2 was close: 0x8000_001E is consistent in EAX but its
other fields describe one core). Not run: `DisableSmt`.

### Decision and implementation

Smallest fix = section 7 step 2, reduced to what WHP accepts. `hvworker_hv::cpuid::topology_overrides(cpus)` returns two
`WHV_X64_CPUID_RESULT2` entries for `cpus >= 2` (none for 1): leaf 1 (EDX bit 28; EBX[23:16] = `cpus` rounded up to a power of
two) and leaf 0x8000_0008 (ECX[7:0] = `cpus - 1`, ECX[15:12] = ceil(log2 `cpus`)). `Partition::set_cpuid_results2` sets property
0x100D; `vm.rs` calls it right after `LocalApicEmulationMode`, before `WHvSetupPartition`.

Findings from the rejected variants (read back with the apic test, `HVWORKER_APIC_OVERRIDE=1`, `HVWORKER_APIC_ONLY=<hex leaf>`,
`HVWORKER_APIC_FLAGS=<n>`):

- `Mask` is a bit mask of the bits of `Output` that replace WHP's default: leaf 1 with mask EBX 0x00ff0000 gave EBX
  00020800 (VP 0) and 01020800 (VP 1), i.e. the per-VP APIC id byte survived; EDX 078bfbff -> 178bfbff. Leaf 0x8000_0008 ECX
  became 00001001.
- `WHvSetPartitionProperty(0x100D)` accepts a `VpSpecific` (flag 2) entry, but `WHvSetupPartition` then fails with
  0xC035000E (-1070268402), for leaf 1 (vp 0) and for leaf 0x8000_001E (flags 2 and 3). Two entries for the same leaf with
  flags 0 also made the run fail (not read further). So per-VP values cannot be set this way on this build, and leaf 0x8000_001E
  (core id = VP index) is not overridden. Its EAX is already per VP. [U: whether the core id 0 on both VPs matters to the
  guest; the boot below shows no sibling warning.]
- No leaf 0xB or 0x1F is added (the kernel did not need it).

### Linux boots (`hvworker-vm`, `tests/linux.rs`, 60 s deadline each, logs `boot2.log`, `boot1.log` in the scratchpad)

- 2 CPUs (`two_processors_boot_and_exchange_ic`, passed): `smp: Brought up 1 node, 2 CPUs`, **`smpboot: Max logical packages: 1`**
  (was 2), **no `Converting physical ... to logical die` line**, heartbeat and time sync asserts held. Exits per VP
  [42988, 201] (earlier recorded VP 1 count 436 was from a different run length; not compared like for like).
- 1 CPU (`the_host_kernel_boots_and_answers_the_integration_components`, passed): `Brought up 1 node, 1 CPU`, `Max logical
  packages: 1`, override list omitted.
- Unchanged and unrelated: the unchecked `WRMSR 0xc001001f` call trace (`amd_bus_cpu_online`) is in the 2-CPU log and was
  there before.

### Unconfirmed

- Linux's reading of the leaves (still recalled, not read from source); the guest shows no `lscpu`/sysfs evidence of
  `physical_package_id`, only the `smpboot` lines.
- Per-VP `VpSpecific` entries: the cause of 0xC035000E (flag, ordering, or this build) is not known.
- `WHvPartitionPropertyCodeDisableSmt` was not tried.
