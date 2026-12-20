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
