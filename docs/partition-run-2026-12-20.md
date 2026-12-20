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
