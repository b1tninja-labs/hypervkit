# Partition run of the ignored tests, 2026-12-20

The owner said (in chat, 2026-12-20) to run the ignored partition tests without asking and that the envelope may grow as needed. This
run used the script `scripts/run-guest-tests.ps1 -IKnowThisStartsPartitions` on a clean `git archive` copy of commit `60b6a15`, one
test at a time, with the host's WSL2 kernel for the Linux guests. No existing VM, no disk image and nothing under `D:\hurd` was touched.
The output log was `D:\temp\hvworker-guest-logs-20261220-071402` (not kept in the repository).

## Result: 30 of 33 passed, 3 failed

All 28 tests of `hvworker-vm/linux`, `hvworker-sys/*` and `hvworker/real_net_probe`, plus the two `two_bare_partitions_*` tests, passed.
That includes the new `the_windows_mask_leaf_values_are_recorded`, `which_synthetic_feature_masks_setup_accepts` and the Linux
integration, PCI, KVP, shutdown, two-processor and I/O APIC / HPET tests. This is the first run of the ignored set since the Windows
profile work landed, so it is also a check that the default (Linux) path still boots a real guest with every Windows path off.

The three failures are the `two_guests_*` tests that run two partitions in one process:

- `two_guests_two_partitions_in_one_process_both_power_off`: guest A booted and powered off after 41,231 exits; guest B failed at
  boot with `WHvMapGpaRange failed: 0xc0370008`.
- `two_guests_on_one_switch_both_get_arp_dhcp_and_echo_from_the_peer` and
  `two_guests_on_one_switch_without_a_peer_see_each_others_broadcasts`: the same second-partition mapping refusal.

This matches the earlier experiment recorded in `ROADMAP.md` (a second partition in one process cannot map its memory). It is not a
regression from this round. The tests stay ignored; whether two partitions need two processes is an open owner question.

## What the Windows-mask recording showed

`the_windows_mask_leaf_values_are_recorded` set the synthetic feature mask 0x400fff with APIC emulation on. WHP accepted it, and the
guest read these leaf values (EAX, EBX, ECX, EDX):

| Leaf | EAX | EBX | ECX | EDX |
|---|---|---|---|---|
| 0x40000003 | 0xe7f | 0x0 | 0x2 | 0xe0130 |
| 0x40000004 | 0x228 | 0x0 | 0x0 | 0x0 |
| 0x40000005 | 0xf0 | 0x800 | 0x1740 | 0x0 |
| 0x40000006 | 0xe | 0x0 | 0x0 | 0x0 |

- Leaf 3 EAX bit 9 (the reference TSC page) is set and leaf 3 EDX bit 8 (the frequency MSRs) is set: both predictions held.
- Leaf 6 EAX bit 9 is clear, which the clock path of the Windows kernel reading requires.
- `rdmsr 0x40000022` returned 0 (EDX:EAX = 0:0). The prediction that it would be non-zero did **not** hold: with the mask bit set WHP
  advertises the frequency MSRs but serves a zero value. The enlightenment audit's fallback applies: set the partition properties
  0x1007 and 0x1008 (the guest reads the TSC and APIC frequency from them) instead of, or as well as, the mask bit.
  `VmConfig.windows_frequency_msrs` therefore does not yet give a Windows guest a usable frequency.

These are WHP's answers on this host with a Linux guest stub reading the registers; no Windows guest has run.

## Frequency properties 0x1007 and 0x1008 (2026-12-20, later the same day)

The fallback of the previous section was tried. `WinHvPlatformDefs.h` (SDK 10.0.26100.0, read raw as `docs/sources.md` S9 does) names
`WHvPartitionPropertyCodeProcessorClockFrequency` = 0x00001007 (line 2231) and `WHvPartitionPropertyCodeInterruptClockFrequency` =
0x00001008 (line 2233, x64); both members of `WHV_PARTITION_PROPERTY` are `UINT64`, and the header gives no unit. The same quantities
are capabilities `WHvCapabilityCodeProcessorClockFrequency` 0x1004 and `WHvCapabilityCodeInterruptClockFrequency` 0x1005
(`Capabilities::processor_clock_frequency` and `interrupt_clock_frequency` in `hvworker-sys`). `WHvGetPartitionProperty` is not bound in
`hvworker-sys`, so the host's own values come from the capabilities, the documented source (the `tsc_early_khz=3000000` of the Linux
command line is a hint to a guest kernel, not a source). Hz is assumed and **unconfirmed**.

What was built: `Partition::set_processor_clock_frequency` and `set_interrupt_clock_frequency` (`hvworker-sys/src/clock_frequency.rs`;
Hz, refused with `E_INVALIDARG` before any platform call outside 100 MHz to 10 GHz and 1 MHz to 10 GHz, bounds that are the host's
choice), `VmConfig::tsc_hz` (default `None`: the host capability; needs `windows_frequency_msrs`; refused if unreadable, zero or out of
range), the APIC value always from the host capability (no fixed value: there is no source for one), the properties set before
`WHvSetupPartition` only when `windows_frequency_msrs` is set, `--tsc-hz <N>` (needs `--windows-frequency-msrs`) and a report line
`windows clock: tsc hz N` printed only when `--tsc-hz` is given. With the flag off nothing is set and the report is unchanged.

Run: the new ignored test `the_windows_mask_with_frequency_properties_is_recorded` (`hvworker-sys/tests/cpuid.rs`), mask 0x400fff, one
partition at a time, through `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter frequency`, from a `git archive` copy of
HEAD 325f8f2 plus the working-tree files. Logs `D:\temp\hvworker-guest-logs-20261220-073409` and `-073437` (not kept in the repository).

| Case | Property results | Leaf 3 EAX / EDX | `rdmsr 0x40000022` | `rdmsr 0x40000023` |
|---|---|---|---|---|
| host values: processor 4299903646, interrupt 200000000 | both `Ok(())`, `WHvSetupPartition` `Ok(())` | 0xe7f / 0xe0130 | 0x0:0x0 | 0x0:0x0 |
| explicit 3000000000 and 1000000000 | both `Ok(())`, setup `Ok(())` | 0xe7f / 0xe0130 | 0x0:0x0 | 0x0:0x0 |

Leaves 4 to 6 were identical to the table above in both cases. **Outcome: WHP accepts both properties (no HRESULT to record), and the two
frequency MSRs still read zero.** So the properties do not by themselves make WHP serve the frequency MSRs, at least when a guest
reads them with the default MSR handling of this partition (no MSR exit bitmap, no action list entry for them). What this does not
show: whether the guest's `rdmsr` of a synthetic MSR reaches WHP's synthetic-MSR emulation at all or is the default read-as-zero of
an unhandled MSR; the next step would be an MSR exit for 0x40000022 and 0x40000023 so that the monitor sees the access and can answer
(the TLFS layout of those MSRs is unread here). `VmConfig::windows_frequency_msrs` with the properties therefore still does not give
a Windows guest a usable frequency; the option stays opt-in and unconfirmed.

## Correction: the frequency MSRs are served by WHP, with no MSR exit (2026-12-20, later still)

**The two earlier sections' "`rdmsr 0x40000022` returns 0" was a defect of the recording, not a platform answer.** The recording
tests (`the_windows_mask_leaf_values_are_recorded`, `the_windows_mask_with_frequency_properties_is_recorded`) ran the guest twice
without stepping `Rip` over the port write that ended the first run. A port exit leaves `Rip` on the `out`, so the second run repeated
the same exit, the `rdmsr` instructions after it never executed, and the result words stayed at the 0 the memory started with. The
tests now call `step_over_port_write` between the runs. The leaf values of the first section are unaffected (they were stored
before the first port write).

**What the header supports** (`WinHvPlatformDefs.h`, SDK 10.0.26100.0, read raw as `docs/sources.md` S9 does; line numbers are that
file's): `WHV_X64_MSR_EXIT_BITMAP` (:2330-2344, 8 bytes) has the bits `UnhandledMsrs` 0, `TscMsrWrite` 1, `TscMsrRead` 2,
`ApicBaseMsrWrite` 3, `MiscEnableMsrRead` 4 and `McUpdatePatchLevelMsrRead` 5; it is the property `WHvPartitionPropertyCodeX64MsrExitBitmap`
= 5 (:2212) and capability 4 (:1392). So the bitmap can select the TSC (read and write), the APIC base (write), `IA32_MISC_ENABLE`
(read) and the microcode patch level (read) by name, and every MSR the platform does not handle through bit 0; it cannot name an arbitrary
MSR. Arbitrary MSRs are selected by `WHvPartitionPropertyCodeMsrActionList` = 0x100F (:2242; `WHV_MSR_ACTION_ENTRY`, 8 bytes, :2660-2668;
`WHV_MSR_ACTION` 0 default, 1 ignore-write-read-zero, 2 exit, :2673-2678). Both need `WHV_EXTENDED_VM_EXITS.X64MsrExit` (bit 1, :1489).
The exit is `WHvRunVpExitReasonX64MsrAccess` with `WHV_X64_MSR_ACCESS_CONTEXT` (:3000-3009, 24 bytes): `AccessInfo` (u32, `IsWrite`
bit 0), `MsrNumber` (u32), `Rax`, `Rdx`. The header names no completion call: the VMM writes `Rax` and `Rdx` (the low and high 32 bits of
the value, for a read) and `Rip` (+ `InstructionLength`) with `WHvSetVirtualProcessorRegisters`, or writes `WHvRegisterPendingEvent` for
a `#GP`. `hvworker-sys` (`msr.rs`) and the monitor's existing MSR table already do exactly this.

**Run** (the script `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions`, one partition at a time, from a clean `git archive` copy of
HEAD b6f46c1 plus the two changed files; `-Filter with_an_msr_exit`, `-Filter windows_mask`, `-Filter frequency`; logs
`D:\temp\hvworker-guest-logs-20261220-080826`, `-080841`, `-080906` and `-080920`, not kept in the repository). New ignored tests
`the_frequency_msrs_with_an_msr_exit_are_recorded` and `the_frequency_msrs_with_an_msr_exit_and_properties_are_recorded`
(`hvworker-sys/tests/cpuid.rs`): mask 0x400fff, xApic emulation, a real-mode guest at 0x400 that reads leaves 3 to 6, executes `rdmsr`
0x40000022 and 0x40000023, then `wrmsr` 0x40000022 (eax 1, edx 0), with the real-mode `#GP` vector pointing at a stub that writes 3 to port
0x80 and with every MSR exit that did occur to be answered with marker values (`0x1111222233334444` and `0x5555666677778888`).

| Attempt | Levers | `ExtendedVmExits` X64MsrExit | MSR exits seen | `rdmsr 0x40000022` | `rdmsr 0x40000023` | `wrmsr 0x40000022` |
|---|---|---|---|---|---|---|
| 1 | action list: both MSRs, read and write = Exit; no properties | `Ok(())`, list `Ok(())`, setup `Ok(())` | 0 | 0x1:0x4b529e (4299903646) | 0x0:0xbebc200 (200000000) | port write of 3 from the `#GP` stub (rip 0x202) |
| 2 | `X64MsrExitBitmap` bit 0 (UnhandledMsrs) alone; no properties | `Ok(())`, bitmap `Ok(())`, setup `Ok(())` | 0 | 0x1:0x4b529e | 0x0:0xbebc200 | same |
| 3 | both levers and both properties from the host capabilities | all `Ok(())`, setup `Ok(())` | 0 | 0x1:0x4b529e | 0x0:0xbebc200 | same |

Leaf 3 was EAX 0xe7f, EDX 0xe0130 (EDX bit 8 and EAX bit 9 set) in every case, and leaves 4 to 6 as in the first section. In attempt 3 the
properties were the host's own, so the values equal the capabilities (processor 4299903646, interrupt 200000000).

**Outcome: no MSR exit occurs for 0x40000022 or 0x40000023, for a read or a write, with any of the three levers.** WHP serves both reads
itself (the guest saw the host's values even with no property set, so the platform handles them whenever the mask bit is set), and a
write faults with `#GP` (the guest reached its `#GP` stub). Nothing was left for a monitor to answer, so **no monitor-side handler was
built**: the condition for step 3 of the task, exits occurring, is false, and a handler could never run. The existing path
(`VmConfig::windows_frequency_msrs` setting mask bit 11 and the two properties) is therefore already complete.

**Properties override the values, and the unit is Hz** (`the_windows_mask_with_frequency_properties_is_recorded`, after the fix): with
the properties set to the host's values the guest read 0x1:0x4b529e and 0x0:0xbebc200; with 3000000000 and 1000000000 it read 0x0:0xb2d05e00
and 0x0:0x3b9aca00, which are those numbers. The first section's `0x1:0x4b529e` (mask only, 0x40000022) is the platform default, the
host's own processor clock. The unit that the second section called assumed and **unconfirmed** is now **observed**: Hz.

**A side observation** (attempt "action list, no apic emulation", the local APIC left in its default mode): `set InterruptClockFrequency`
failed with `HResult(-2147024846)` (0x80070032), `ProcessorClockFrequency` was accepted, and `WHvSetupPartition` failed with
`HResult(-1070268411)` (0xC0350005). The interrupt-clock property therefore needs the local APIC emulation the monitor always sets
(xApic); the cause of the setup failure was not isolated further.

Not run: the ARM-side or Intel/AMD-specific differences, and a Windows guest. The leaf-6 and leaf-5 values and every other claim above
are what WHP returned to a real-mode stub on this host and say nothing about what a Windows kernel does with them.
