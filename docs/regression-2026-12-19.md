# Regression and soak runs (2026-12-19)

Measured on the development host (AMD Ryzen 9 9950X3D, Windows 11 26300, Hyper-V host build 10.0.26100.10248 as the guest
reports it), guest kernel `C:\Program Files\WSL\tools\kernel` (Linux 6.6.87.2-microsoft-standard-WSL2). Built from a
`git archive` copy of HEAD 287d584 (not the live tree, so other agents' edits did not enter), `CARGO_TARGET_DIR` outside the
repository. One partition at a time, 256 MiB, at most 2 vCPUs, no disk, no external network. Before each run the process list
was checked for stray `hvworker` and test processes; the only one seen was another agent's `hvworker_virtio-*` test binary
(not a partition, not started here, left alone). Nothing was committed, pushed, downloaded or elevated. No product code was
changed and no assertion was loosened.

Durations are wall-clock seconds of the `cargo test` process (including cargo start-up), and "internal" is the `finished in`
figure the test harness printed. Soak durations are the `ended:` host time.

## 1. Ignored partition tests, each alone

Each was run as `cargo test -p <crate> --test <file> -- --ignored --exact <name> --nocapture --test-threads=1`.
`scripts\run-guest-tests.ps1 -List` prints only the tests of `linux.rs` and `hvworker-sys/tests/*.rs` and
`real_net_probe.rs`; the full list is from `cargo test --workspace -- --ignored --list`: **37 ignored tests, 37 passed, 0 failed**.
Nothing failed, so there was nothing to re-run.

| Crate / file | Test | Result | Wall (s) | Internal (s) |
|---|---|---|---|---|
| hvworker / real_net_probe | the_real_guest_gets_an_arp_reply_a_dhcp_offer_and_an_echo_reply_from_the_peer | ok | 3 | 2.34 |
| hvworker-sys / apic | two_processors_report_their_apic_ids_and_topology_leaves | ok | 1 | 0.83 |
| hvworker-sys / cpuid | does_setup_accept_synic_with_apic_emulation | ok | 5 | 4.25 |
| hvworker-sys / cpuid | the_guest_reads_the_hyper_v_cpuid_leaves_after_setting_synthetic_features | ok | 1 | 0.57 |
| hvworker-sys / cpuid | the_guest_reads_the_hyper_v_cpuid_leaves_on_a_default_partition | ok | 1 | 0.80 |
| hvworker-sys / cpuid | the_guest_reads_the_synic_msrs_with_apic_emulation | ok | 1 | 0.66 |
| hvworker-sys / cpuid | which_synthetic_feature_masks_setup_accepts | ok | 3 | 2.29 |
| hvworker-sys / dirty_bitmap | a_tracked_mapping_reports_a_bitmap_of_one_bit_per_page | ok | 1 | 0.38 |
| hvworker-sys / hypercall | the_guest_calls_hv_signal_event_through_the_hypercall_page | ok | 1 | 0.76 |
| hvworker-sys / interrupt | a_posted_message_interrupts_the_guest_and_it_posts_one_back | ok | 2 | 0.81 |
| hvworker-sys / linux | the_host_kernel_boots_far_enough_to_print | ok | 62 | 61.04 |
| hvworker-sys / partition | an_empty_partition_can_be_created_set_up_and_deleted | ok | 2 | 0.54 |
| hvworker-sys / synic | a_posted_message_reaches_the_guest_slot | ok | 1 | 0.81 |
| hvworker-sys / translate_gva | identity_mapped_long_mode_tables_translate_gva_to_the_same_gpa | ok | 1 | 0.56 |
| hvworker-sys / vp | five_bytes_of_real_mode_code_exit_on_an_io_port_write | ok | 2 | 1.44 |
| hvworker-sys / xsave_state | the_xsave_area_read_back_can_be_written_back | ok | 2 | 0.81 |
| hvworker-vm / kvp_linux | kvp_negotiates_once_a_daemon_registers | ok | 16 | 14.77 |
| hvworker-vm / kvp_linux | kvp_request_a_silent_daemon_leaves_unanswered_is_failed_by_the_driver | ok | 45 | 42.69 |
| hvworker-vm / linux | console_of_record_is_hvc0_without_irq_clash | ok | 61 | 60.31 |
| hvworker-vm / linux | ioapic_and_hpet_are_seen_by_the_guest | ok | 41 | 40.28 |
| hvworker-vm / linux | kvp_channel_opens_and_the_guest_never_answers_without_a_daemon | ok | 32 | 15.56 |
| hvworker-vm / linux | pci_balloon_target_reaches_the_driver | ok | 80 | 60.42 |
| hvworker-vm / linux | pci_console_binds_and_carries_data | ok | 65 | 60.07 |
| hvworker-vm / linux | pci_devices_bind_on_two_processors | ok | 60 | 60.11 |
| hvworker-vm / linux | pci_net_and_balloon_bind | ok | 60 | 60.09 |
| hvworker-vm / linux | pci_net_carries_a_raw_frame_and_echoes_it | ok | 62 | 60.40 |
| hvworker-vm / linux | shutdown_request_powers_the_guest_off | ok | 7 | 6.09 |
| hvworker-vm / linux | the_host_kernel_boots_and_answers_the_integration_components | ok | 62 | 60.63 |
| hvworker-vm / linux | two_processors_boot_and_exchange_ic | ok | 61 | 60.24 |
| hvworker-vm / netvsc_linux | the_guest_gets_nvsp_and_rndis_control_answers_from_a_responder | ok | 47 | 45.25 |
| hvworker-vm / netvsc_linux | the_guest_probe_alone_with_a_sleeper_initrd_is_answered | ok | 45 | 45.14 |
| hvworker-vm / netvsc_linux | the_guests_frames_reach_the_sink_and_an_injected_frame_is_completed | ok | 48 | 46.30 |
| hvworker-vm / probe_linux | probe_channel_records_the_network_class_probe | ok | 64 | 60.24 |
| hvworker-vm / probe_linux | probe_channel_records_the_scsi_class_probe | ok | 60 | 60.22 |
| hvworker-vm / probe_linux | probe_channel_records_the_shutdown_class_control | ok | 63 | 60.10 |
| hvworker-vm / storvsc_linux | storvsc_absent_target_is_answered | ok | 58 | 45.56 |
| hvworker-vm / storvsc_linux | the_guest_completes_the_storvsc_handshake_against_a_responder_with_no_disk | ok | 51 | 46.20 |

Notes:

- The doc and `AGENTS.md` count 34 ignored tests in `hvworker-vm` and `hvworker-sys`; today's listing shows 15 in
  `hvworker-sys`, 21 in `hvworker-vm` (`netvsc_linux` has 3, not 1) and 1 in `hvworker` (`real_net_probe`): 37 in all.
- Eleven tests run to their own 60 s deadline (internal 60.0 to 61.0 s), so a test's wall time can exceed 60 s by the
  start-up and teardown time (up to 65 s here). That is the tests' design, not a hang. The extra wall time of
  `pci_balloon_target_reaches_the_driver` (80 s against 60.42 s internal) and of `kvp_channel_opens_...` and the two
  `storvsc_linux` tests is not guest time (the harness reported 60.42 s); where it went (cargo start-up or build-directory contention are
  guesses) was not reproduced and not investigated.

## 2. Release binary runs

Binary: `hvworker run --kernel wsl ...` (release build of 287d584). `--follow --timestamps` prefix is host seconds since the
start, then the guest's own kernel clock. The exit code was not captured by the harness (the `ended:` line is the evidence);
every run ended with a clean `ended: guest powered off`.

| Run | Command (after `run --kernel wsl`) | Result | Host time | Exits | Notes |
|---|---|---|---|---|---|
| a1 | `--initrd builtin-sleeper --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60 --shutdown-after 30` | powered off | 36.63 s | 41227 | `reboot: Power down` at guest 33.415 s |
| a2 | same | powered off | 36.85 s | 41223 | guest 33.537 s |
| a3 | same | powered off | 38.33 s | 41227 | guest 33.438 s |
| b1 | `--net-switch --net-peer 10.0.2.2 --initrd builtin-net-probe --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60` | powered off, probe passed | 8.88 s | 45281 | guest sent 3, received 3 |
| b2 | same | powered off, probe passed | 9.26 s | 45286 | guest sent 4, received 3, peer drop 1 |
| b3 | same | powered off, probe passed | 8.86 s | 45286 | guest sent 4, received 3, peer drop 1 |
| b4 to b7 | same plus `--verbose` (for the 4th frame) | powered off, probe passed | 7 s, 3 s, 6 s, 3 s wall | about 45070 | three sent 4, one sent 3 (see anomalies) |
| c1 | `--console --net-switch --net-peer 10.0.2.2 --balloon --gpu 1024x768 --framebuffer 1024x768 --fb-snapshot <dir>\fb1.ppm --initrd builtin-net-probe --cpus 2 --mem-mib 256 --follow --timestamps --timeout-secs 60` | powered off, probe passed | 15.41 s | 51343 (vCPU0 47964, vCPU1 3379) | snapshot 54538 non-black pixels; guest sent 4 |
| c2 | same, `fb2.ppm` | powered off, probe passed | 11.05 s | 51348 (37926 / 13422) | snapshot 54409 non-black pixels; guest sent 5, peer drops 2 |
| d1 | `--initrd builtin-sleeper --follow --timestamps --mem-mib 256 --cpus 2 --timeout-secs 60 --shutdown-after 30 --verbose` | powered off | 41.30 s | 41451 (31590 / 9861) | guest power-down at 35.93 s |
| f1 | `--net --initrd builtin-net-probe --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60` | powered off, probe found no reply | 12.93 s | 45253 | device counters transmitted 13, received 13 |

### a: baseline sleeper, three runs

Counters identical across runs except small exit-count jitter: `exits per vp: [41227]` (41223, 41227), `hypercalls 14 of 2 codes`,
`msr answered 5`, `pm1a power-off write seen true`, `refused posts 185`, `outbox/serial/vmbus-log dropped 0`, 3 channels open at
30.1 s. MSR table use in every run: `OSVW_ID_LENGTH r2 w0, NB_CFG r1 w1, HWCR r1 w0`. No `unchecked` line in the console in any of
the three (grep count 0). `PCI: Using configuration type 1` appears twice in each (see below for the text).

Verbatim fixed lines of a1: `Hypervisor detected: Microsoft Hyper-V`, `Hyper-V: Using enlightened APIC (xapic mode)`,
`clocksource: Switched to clocksource hyperv_clocksource_msr`, `Run /init as init process`, `reboot: Power down`.
Guest time to `Run /init`: 3.77 s, 4.19 s, 3.76 s; guest time to `Power down`: 33.42 s, 33.54 s, 33.44 s. The host-time gap before
the first kernel line varied (0.78 s to 1.68 s) and the gap before `Hypervisor detected` varied (about 1.4 s to 3.5 s), which is host
scheduling.

### b: virtio-net on the switch, peer 10.0.2.2

All seven runs (b1 to b7) showed, in this order and with the fixed text: `net-probe: start`, `ifindex=00000002`, `ifup rc=00000000`,
`mac 020000000001`, `bind rc=00000000`, `arp reply from 020000000002`, `dhcp offer ip 0a00020f`, `icmp echo reply`,
`net-probe: done`. In every run the peer counted `replies 3 (arp 1, echo 1, dhcp offer 1 ack 0 nak 0)`, and the switch
`flooded` equal to the number of frames the guest sent, `refused 0`, `tick regressions 0`, the guest port received 3 frames
(426 bytes), and the device `dropped_rx 0, dropped_tx_backend 0, rejected_tx 0`.

Guest frames sent (port `tx_frames`): b1 3, b2 4, b3 4, b4 4, b5 3 (424 bytes), b6 4 (514 bytes), b7 4 (514 bytes): the
stray 4th frame appeared in 5 of 7 runs. The 4th is always 90 bytes (514 - 424), is flooded by the switch, and is counted by the
peer as `drop_not_for_us: 1` (no other peer drop counter moves, `drop_ethertype 0`). So the peer's link layer saw a frame
whose destination was neither its own MAC nor broadcast. The destination MAC and ethertype were not captured: the program has no
option that logs a frame header, and no product code was changed. The size (90 bytes) and the flooding are what an IPv6
multicast announcement (for example an MLDv2 report, 14 + 40 + 8 + 28) from the guest kernel would give after `ifup`; that is an
inference from the length, not an observation.

### c: everything at once (two runs)

The CLI accepted `--console --net-switch --net-peer --balloon --gpu --framebuffer --fb-snapshot --cpus 2` together
(`--net` and `--net-switch` are exclusive; `--fb-snapshot` needs `--gpu` or `--framebuffer`).

PCI devices as the guest printed them (same in both runs):

    pci 0000:00:00.0: [1b36:0008] type 00 class 0x060000
    pci 0000:00:03.0: [1af4:1043] type 00 class 0x078000     (virtio console)
    pci 0000:00:04.0: [1af4:1041] type 00 class 0x020000     (virtio net)
    pci 0000:00:05.0: [1af4:1045] type 00 class 0xff0000     (virtio balloon)
    pci 0000:00:06.0: [1af4:1050] type 00 class 0x038000     (virtio gpu)

Driver bind: `virtio-pci 0000:00:03.0` to `0000:00:06.0` each print `enabling device (0000 -> 0002)`, `can't derive routing for
PCI INT A` and `PCI INT A: no GSI`. `hv_vmbus: registering driver hv_balloon` appears. Frame buffer lines:
`efifb: framebuffer at 0xfd00000, using 3072k, total 3072k`, `efifb: mode is 1024x768x32, linelength=4096, pages=1`,
`Console: switching to colour frame buffer device 128x48`, `fb0: EFI VGA frame buffer device`. Probe lines as in b, then
`reboot: Power down` (guest 9.24 s in c1, 6.77 s in c2). `smp: Brought up 1 node, 2 CPUs`.

Device status at the end (host report): console `status 0xf driver_ok_seen true`, net slot 4 `0xf true` (transmitted 4 or 5,
received 3), balloon slot 5 `0xf true`, **gpu slot 6 `status 0x1 driver_ok_seen false`, `resets 1`**. The snapshot message says
`boot framebuffer`, so the PPM is the `efifb` boot framebuffer and not the GPU scanout: the guest kernel never brought the
virtio-gpu to DRIVER_OK (only ACKNOWLEDGE). Whether this kernel has a virtio-gpu driver was not checked.
The console device's `output_bytes` is 0 (the serial port is the console of record in this configuration, so nothing was
written to `hvc0`).

### d: two vCPUs, 60 s envelope

`smp: Brought up 1 node, 2 CPUs`, `Total of 2 processors activated (12000.00 BogoMIPS)`, ended `guest powered off` at 41.30 s host
time, `reboot: Power down` at guest 35.93 s, `exits per vp: [31590, 9861]`, `msr answered 8`
(OSVW_ID_LENGTH r3 w0, NB_CFG r2 w2, HWCR r1 w0), `msr faults 4` (`rdmsr 0xc0010000 x1`, `rdmsr 0xc0011029 x3`), no `unchecked` or
`trap` line in the console or report. The MSR report is a total over both vCPUs: it has no per-vCPU breakdown, so a per-vCPU check
was not possible.

### e: PPM to PNG

`python -I scripts\ppm2png.py fb1.ppm fb1.png` and `fb2.ppm` -> PNG: both 1024x768, the PNGs are 29590 and 29766 bytes (the PPM is
2359312 bytes). `scripts\view-snapshot.ps1` gave a byte-identical PNG for fb1 and exited 0. Non-black pixels, counted from the
PPM independently: fb1 54538, fb2 54409 (both equal the figures `hvworker` printed). The fb1 PNG was opened and shows the kernel boot text up to
`net-probe: done` and `reboot: Power down`; fb2 was not looked at.

### f: net-probe against the echo peer (`--net`)

The guest console says, in order: `net-probe: start`, `ifindex=00000002`, `ifup rc=00000000`, `mac 020000000001`, `bind rc=00000000`,
`net-probe: no arp reply` (about 1.0 s later), `net-probe: no dhcp offer` (about 0.9 s later), `net-probe: no icmp echo reply`
(about 1.1 s later), `net-probe: done`, `reboot: Power down`; the run ended `guest powered off` at 12.93 s. The device counters were
`transmitted 13, received 13, dropped_rx 0` and `notifies [1, 13]`: the echo backend returns every frame the guest sends, and
the probe's own request does not count as a reply. This is the expected behaviour for the echo peer.

## 3. Anomalies

1. **A 4th guest frame in 5 of 7 `--net-switch` runs** (see b): 90 bytes, flooded, dropped by the peer as `drop_not_for_us`.
   Reproduced. Cause not captured (destination MAC and ethertype are not logged anywhere); likely guest-kernel IPv6 multicast
   traffic after `ifup`, by length only. Not a regression: the probe passes with or without it. In c2 it was 2 extra frames
   (`guest port sent 5`, peer drops 2).
2. **virtio-gpu stays at status 0x1 (never DRIVER_OK) with the WSL kernel** (c1, c2): the `--fb-snapshot` of a `--gpu` run is
   the efifb boot framebuffer. Reproduced twice. Whether the kernel has the driver was not checked.
3. **`genirq: Flags mismatch irq 4. 00000080 (ttyS0) vs. 00000000 (virtio2-stats)`** in the `--console --balloon --net-switch`
   boot (c1, c2). Known: `docs/irq-clash-notes.md`. It did not stop any device from reaching DRIVER_OK (balloon status 0xf).
4. **`msr faults ... rdmsr 0xc0010000 x1, rdmsr 0xc0011029 x2` (x3 with 2 vCPUs)** in every run: the guest gets `#GP` for MSRs outside
   the table. Reported by the monitor itself as designed (not unchecked, not a trap); the guest survived all of them.
5. **`refused posts` 82 to 185** in every run: the known benign occupied-slot retry (`AGENTS.md`).
6. **Documentation figures out of date**: 37 ignored tests, not 34; `netvsc_linux` has 3 (see section 1). Not edited here (another
   agent may hold `docs/quickstart.md`).
7. **Wall time over 60 s** for tests that run to a 60 s deadline internally (61 to 65 s, one 80 s): see the note in section 1.
8. No `unchecked` MSR line, no `trap` line, no panic, no unhandled exit and no leftover partition process in any run. The kernel's
   `PCI: Using configuration type 1` lines appeared (2 per boot in a and d).

## 4. What was not run

- No test or run with a disk, external network, more than 2 vCPUs, more than 256 MiB or longer than a test's own 60 s deadline.
- `scripts\run-guest-tests.ps1` was not used (its list covers 26 of the 37 tests and its run path is unexercised); a runner of my own ran
  each test individually with the same flags the script uses.
- Exit codes of the release runs were not recorded (the `ended:` line was).
- Per-vCPU MSR counts, the destination MAC and ethertype of the 4th frame and the guest's virtio-gpu driver were not obtainable
  without changing product code.
- The Windows-guest, VMBus storage and netvsc paths beyond the three `netvsc_linux` and two `storvsc_linux` tests were not exercised.


## 5. Final regression of the refactored tree (2026-12-19, HEAD 45b61ee)

Same host as above (the host was busier this time: other agents were compiling, so the host-clock figures are larger than in
sections 1 and 2). Built from `git archive HEAD` of **45b61ee** extracted to a scratch directory outside the repository, own
`CARGO_TARGET_DIR` (debug profile for the `#[ignore]` tests, release profile for the `hvworker` binary), so the uncommitted edits other
agents had in the live tree at that moment did not enter. Envelope kept: one partition at a time, 256 MiB, 1 vCPU (2 where a row says
so), at most 60 s per run (the tests' own deadline), no disk, no external network, the WSL kernel read only. Nothing was committed,
pushed, downloaded or elevated; no product code and no assertion was changed. The five `two_guests` partition tests were not run in this
section (they are the subject of `docs/two-guests-2026-12-19.md`).

### 5.1 Ignored tests, each alone

`cargo test --workspace -- --ignored --list` printed **42** ignored tests: the previous 37 plus the 5 of
`crates/hvworker/tests/two_guests.rs`. The 37 others were each started alone from their built test executable as
`<exe> --ignored --exact <name> --nocapture --test-threads=1` (working directory the crate's directory): **37 run, 37 passed, 0 failed,
0 timed out**, so there was nothing to reproduce. The total wall time of the 37 was 1125 s. The wall figure includes process start-up;
"internal" is the harness's `finished in`.

| Crate / file | Test | Result | Wall (s) | Internal (s) |
|---|---|---|---|---|
| hvworker / real_net_probe | the_real_guest_gets_an_arp_reply_a_dhcp_offer_and_an_echo_reply_from_the_peer | ok | 3.3 | 3.03 |
| hvworker-sys / apic | two_processors_report_their_apic_ids_and_topology_leaves | ok | 1.5 | 1.32 |
| hvworker-sys / cpuid | does_setup_accept_synic_with_apic_emulation | ok | 1.7 | 1.56 |
| hvworker-sys / cpuid | the_guest_reads_the_hyper_v_cpuid_leaves_after_setting_synthetic_features | ok | 0.6 | 0.49 |
| hvworker-sys / cpuid | the_guest_reads_the_hyper_v_cpuid_leaves_on_a_default_partition | ok | 0.5 | 0.42 |
| hvworker-sys / cpuid | the_guest_reads_the_synic_msrs_with_apic_emulation | ok | 0.5 | 0.43 |
| hvworker-sys / cpuid | which_synthetic_feature_masks_setup_accepts | ok | 1 | 0.88 |
| hvworker-sys / dirty_bitmap | a_tracked_mapping_reports_a_bitmap_of_one_bit_per_page | ok | 0.3 | 0.14 |
| hvworker-sys / hypercall | the_guest_calls_hv_signal_event_through_the_hypercall_page | ok | 1.8 | 1.60 |
| hvworker-sys / interrupt | a_posted_message_interrupts_the_guest_and_it_posts_one_back | ok | 1.4 | 1.03 |
| hvworker-sys / linux | the_host_kernel_boots_far_enough_to_print | ok | 61.6 | 60.90 |
| hvworker-sys / partition | an_empty_partition_can_be_created_set_up_and_deleted | ok | 1.8 | 0.14 |
| hvworker-sys / synic | a_posted_message_reaches_the_guest_slot | ok | 1.4 | 0.91 |
| hvworker-sys / translate_gva | identity_mapped_long_mode_tables_translate_gva_to_the_same_gpa | ok | 0.4 | 0.19 |
| hvworker-sys / vp | five_bytes_of_real_mode_code_exit_on_an_io_port_write | ok | 0.7 | 0.45 |
| hvworker-sys / xsave_state | the_xsave_area_read_back_can_be_written_back | ok | 0.6 | 0.11 |
| hvworker-vm / kvp_linux | kvp_negotiates_once_a_daemon_registers | ok | 15.8 | 14.51 |
| hvworker-vm / kvp_linux | kvp_request_a_silent_daemon_leaves_unanswered_is_failed_by_the_driver | ok | 42.9 | 42.56 |
| hvworker-vm / linux | console_of_record_is_hvc0_without_irq_clash | ok | 61.3 | 60.34 |
| hvworker-vm / linux | ioapic_and_hpet_are_seen_by_the_guest | ok | 42 | 40.64 |
| hvworker-vm / linux | kvp_channel_opens_and_the_guest_never_answers_without_a_daemon | ok | 18.3 | 15.96 |
| hvworker-vm / linux | pci_balloon_target_reaches_the_driver | ok | 62.5 | 60.80 |
| hvworker-vm / linux | pci_console_binds_and_carries_data | ok | 63.1 | 60.29 |
| hvworker-vm / linux | pci_devices_bind_on_two_processors | ok | 62.9 | 60.44 |
| hvworker-vm / linux | pci_net_and_balloon_bind | ok | 60.6 | 60.20 |
| hvworker-vm / linux | pci_net_carries_a_raw_frame_and_echoes_it | ok | 60.6 | 60.20 |
| hvworker-vm / linux | shutdown_request_powers_the_guest_off | ok | 9.4 | 7.55 |
| hvworker-vm / linux | the_host_kernel_boots_and_answers_the_integration_components | ok | 61.7 | 60.32 |
| hvworker-vm / linux | two_processors_boot_and_exchange_ic | ok | 61.6 | 60.34 |
| hvworker-vm / netvsc_linux | the_guest_gets_nvsp_and_rndis_control_answers_from_a_responder | ok | 48.4 | 45.31 |
| hvworker-vm / netvsc_linux | the_guest_probe_alone_with_a_sleeper_initrd_is_answered | ok | 46.4 | 45.54 |
| hvworker-vm / netvsc_linux | the_guests_frames_reach_the_sink_and_an_injected_frame_is_completed | ok | 46.7 | 45.32 |
| hvworker-vm / probe_linux | probe_channel_records_the_network_class_probe | ok | 62.3 | 60.52 |
| hvworker-vm / probe_linux | probe_channel_records_the_scsi_class_probe | ok | 61.9 | 60.33 |
| hvworker-vm / probe_linux | probe_channel_records_the_shutdown_class_control | ok | 64.2 | 60.64 |
| hvworker-vm / storvsc_linux | storvsc_absent_target_is_answered | ok | 46.4 | 45.20 |
| hvworker-vm / storvsc_linux | the_guest_completes_the_storvsc_handshake_against_a_responder_with_no_disk | ok | 47.1 | 45.58 |

Process check before each test (by process name: `hvworker*` and the names of the test executables): clean before 32 of the 37. Five
times a process carrying the name of one of this repository's test executables belonged to someone else, and it is not known whether
any of them was a partition: `two_guests-44dd5b42cde04920` (pid 82628, seen once, before
`an_empty_partition_can_be_created_set_up_and_deleted`, gone a few seconds later), `hvworker_netport-...` (pid 45380),
`hvworker_netpeer-...` (pid 104408) and `hvworker_vm-...` (pid 34464), which are model or unit-test binaries that start no partition, and
`linux-913a2fe09751e09c` (pid 59544, the `hvworker-sys` `linux` test executable, which holds an ignored partition test; it may have been a
`--list`). None of them was started or touched by this run.

### 5.2 Release binary runs (`hvworker run --kernel wsl ...`, release build of 45b61ee)

Every run exited with code 0 and ended `guest powered off`. Wall is the process wall clock. Arguments are those after `run --kernel wsl`:

| Run | Arguments | Wall (s) | Exits | Result |
|---|---|---|---|---|
| a1 | `--initrd builtin-sleeper --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60 --shutdown-after 30` | 37.7 | 41225 | `reboot: Power down` at guest 33.280 s |
| a2 | same | 43.7 | 41221 | guest 35.919 s |
| a3 | same | 45.4 | 41225 | guest 37.369 s |
| b1 | `--net-switch --net-peer 10.0.2.2 --initrd builtin-net-probe --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60` | 16.8 | 45288 | probe passed, guest port sent 4 received 3 |
| b2 | same | 17.3 | 45284 | probe passed, sent 4 received 3 |
| b3 | same | 8.3 | 45284 | probe passed, sent 4 received 3 |
| c1 | `--console --net-switch --net-peer 10.0.2.2 --balloon --gpu 1024x768 --framebuffer 1024x768 --fb-snapshot fb1.ppm --initrd builtin-net-probe --cpus 2 --mem-mib 256 --follow --timestamps --timeout-secs 60` (default MSR policy, `fault`) | 24.9 | 51345 (37922 / 13423) | probe passed, sent 6 received 3, 55732 non-black pixels |
| c2 | same with `--fb-snapshot fb2.ppm --unknown-msr read-zero-write-ignore` | 28.0 | 51352 (39326 / 12026) | probe passed, sent 5 received 3, 55742 non-black pixels |
| d1 | `--initrd builtin-sleeper --follow --timestamps --mem-mib 256 --cpus 2 --timeout-secs 60 --shutdown-after 30 --verbose` | 44.9 | 41459 (31494 / 9965) | `reboot: Power down` at guest 37.591 s |
| f1 | `--net --initrd builtin-net-probe --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60` | 13.5 | 45254 | probe found no reply (echo peer), as expected |

Row a: counters identical in the three runs apart from the exit count (41225, 41221, 41225): `hypercalls 14 of 2 codes`, `msr answered 5`,
`pm1a power-off write seen true`, 3 channels open at 30.1 to 30.3 s, `msr: OSVW_ID_LENGTH r2 w0, NB_CFG r1 w1, HWCR r1 w0`, and
`msr faults ... : 3; by MSR: rdmsr 0xc0010000 x1, rdmsr 0xc0011029 x2`. No `unchecked` line in any.

Row b: the console showed in every run `net-probe: start`, `ifindex=00000002`, `ifup rc=00000000`, `mac 020000000001`, `bind rc=00000000`,
`arp reply from 020000000002`, `dhcp offer ip 0a00020f`, `icmp echo reply`, `net-probe: done`; `net switch: frames in 7 out 7 (flooded 4),
guest port sent 4 received 3 refused 0, tick regressions 0`; `net peer: frames 4 replies 3 (arp 1, echo 1, dhcp offer 1 ack 0 nak 0) drops 1`.

#### The stray frame (the net-peer `not-for-us` line, verbatim, every net-switch run)

    b1  net peer: not-for-us dst 33:33:00:00:00:16 type 0x86dd len 90 x1; other 0 short 0
    b2  net peer: not-for-us dst 33:33:00:00:00:16 type 0x86dd len 90 x1; other 0 short 0
    b3  net peer: not-for-us dst 33:33:00:00:00:16 type 0x86dd len 90 x1; other 0 short 0
    c1  net peer: not-for-us dst 33:33:00:00:00:16 type 0x86dd len 90 x2; dst 33:33:ff:00:00:01 type 0x86dd len 86 x1; other 0 short 0
    c2  net peer: not-for-us dst 33:33:00:00:00:16 type 0x86dd len 90 x2; other 0 short 0

The 90-byte frame is therefore a frame to destination MAC `33:33:00:00:00:16`, ethertype `0x86dd` (IPv6), 90 bytes long: an IPv6
multicast frame (destination prefix `33:33`), as section 2 guessed from the length. It appeared in 3 of 3 b runs and in both c runs
(twice in each, plus one 86-byte frame to `33:33:ff:00:00:01`, ethertype `0x86dd`, in c1). That the group is the all-MLDv2-capable-routers
group (ff02::16, which maps to `33:33:00:00:00:16`) and that the 86-byte frame is a neighbour solicitation to the solicited-node group
of the guest's `...:00:0001` address are **inferences** from the standard IPv6 multicast-MAC mapping, not observations: the program
prints header fields only, not the payload. The frames are the guest kernel's own IPv6 traffic after `ifup`, not part of the probe, and
the peer drops them as `not for us`, as designed.

#### Row c: MSR policy, side by side (2 vCPUs, all devices)

| | c1 `--unknown-msr fault` (default) | c2 `--unknown-msr read-zero-write-ignore` |
|---|---|---|
| table use | `OSVW_ID_LENGTH r3 w0, NB_CFG r2 w2, HWCR r1 w0` | identical |
| `msr answered` | 8 | 8 |
| report line | `msr faults (the guest got #GP; not in the table; policy fault): 4; by MSR: rdmsr 0xc0010000 x1, rdmsr 0xc0011029 x3` | `msr unknown reads answered 0 and writes ignored (policy read-zero-write-ignore; not in the table; the guest did not get #GP): 12; by MSR: rdmsr 0xc0010000 x1, rdmsr 0xc0010001 x1, rdmsr 0xc0010002 x1, rdmsr 0xc0010003 x1, rdmsr 0xc0010007 x2, wrmsr 0xc0010007 x1, rdmsr 0xc0011029 x3, wrmsr 0xc0011029 x2` |
| outcome | probe passed, powered off, guest 16.328 s `reboot: Power down` | probe passed, powered off, guest 17.678 s |

Under `fault` the guest takes `#GP` on 4 accesses and survives them. Under `read-zero-write-ignore` the same two MSRs (0xc0010000 and
0xc0011029) are answered, and the guest touches more MSRs than under `fault`: 0xc0010001, 0xc0010002, 0xc0010003 and 0xc0010007 (read, and
written once), and 0xc0011029 is also written twice; 12 accesses in all. So the policy changes what the guest does next (its MSR probing
goes on instead of being cut short by the fault), not whether it boots. The extra MSR numbers were not looked up in a source and what the
guest kernel does with them is **unconfirmed**; each policy was run once, so the difference in counts is not shown to be reproducible. The
guest's `genirq: Flags mismatch irq 4 ... (virtio2-stats)` line appeared in both (known, `docs/irq-clash-notes.md`).

Row c also: `smp: Brought up 1 node, 2 CPUs`; device status at the end `console 0xf true`, `net 0xf true` (transmitted 6 and 5, received 3),
`balloon 0xf true`, and **`gpu slot 6 status 0x1 driver_ok_seen false, resets 1`** in both runs (unchanged from section 2 and anomaly 2).
Row d: `smp: Brought up 1 node, 2 CPUs`, `msr answered 8`, `msr faults ... : 4` (`rdmsr 0xc0010000 x1, rdmsr 0xc0011029 x3`), 3 channels open at
30.3 s, and with `--verbose` the IC handshakes and the shutdown request answered. Row f: `net-probe: no arp reply`, `no dhcp offer`,
`no icmp echo reply`, `done`; device counters `transmitted 12, received 12, dropped_rx 0`; `refused posts 82`.

### 5.3 PPM to PNG

`python -I scripts\ppm2png.py fb1.ppm fb1.png` (and fb2): both 1024x768 PNGs (30466 and 30469 bytes; PPM 2359312 bytes, header and size
checked), exit 0. Non-black pixels counted independently from the PPM: fb1 55732 and fb2 55742, equal to the figures `hvworker` printed.
fb2.png was opened: it shows the kernel boot text down to `net-probe: done` and `reboot: Power down` (the boot framebuffer, as before).

### 5.4 Differences from the earlier run (sections 1 to 3)

* Ignored tests: 37 of 37 pass again; durations agree within a few seconds. The extra wall time noted before for
  `pci_balloon_target_reaches_the_driver` (80 s against 60.42 s internal) and `kvp_channel_opens_and_the_guest_never_answers_without_a_daemon`
  (32 s against 15.56 s) did not recur (62 s and 18 s now); its cause was never found.
* The listing is 42 ignored tests, as the owner expected (37 plus the 5 of `two_guests.rs`).
* Guest frames sent in the plain `--net-switch` runs: 4, 4, 4 (before 3, 4, 4): the stray frame is now in 3 of 3 and is identified (above).
  c1 sent 6 (before 4) and c2 sent 5 (before 5); the extra c1 frame is the 86-byte `33:33:ff:00:00:01` one.
* Snapshot non-black pixel counts 55732 and 55742 (before 54538 and 54409): different boot text lengths, not a regression.
* Row f device counters `transmitted 12, received 12` (before 13 and 13); the echo peer still returns every frame. Rows a and d: exit
  counts and MSR counters unchanged.
* Host-clock times were longer (a: 37.7 to 45.4 s against 36.6 to 38.3 s; c1 24.9 s against 15.4 s) with the host loaded by other agents;
  the guest-clock time to `Power down` was 33.3, 35.9 and 37.4 s against 33.4 to 33.5 s before, so a2 and a3 also ran slower on the guest clock.
* The `--unknown-msr read-zero-write-ignore` policy was not exercised in the earlier run; see the comparison above.
* No panic, no `unchecked` line, no `trap` line, no switch refusal (`refused 0`) and no leftover `hvworker` process after any run.
