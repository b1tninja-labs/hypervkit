# Two partitions in one process (2026-12-19)

Question: does WHP on the development host accept two partitions at once in one process, so that two guests can share the in-process
switch (`docs/ethernet-nic-plan.md` sections 14 to 18)? The owner approved the experiment in chat on 2026-12-19 (two partitions in one
process, two guests on one in-process switch). Envelope kept: 256 MiB per partition, 1 vCPU each, at most 60 s, no disk, no external
network, the WSL kernel `C:\Program Files\WSL\tools\kernel` read only, one experiment at a time, no other process started or stopped.

Host: the one of `docs/regression-2026-12-19.md` (Windows 11 26300). Built from a `git archive` copy of HEAD 3a80540 with the new test
file overlaid, `CARGO_TARGET_DIR` outside the repository (debug profile). Before each run `tasklist` was checked for `hvworker` and test
processes: none of ours; one `hvworker_vm-*` test binary of another agent was present before run 4 and was left alone. The `vmwp`,
`vmmem` and `vmcompute` processes present at the start belong to others and were not touched.

The tests are `crates/hvworker/tests/two_guests.rs` (all `#[ignore]`, listed by `scripts\run-guest-tests.ps1 -List -Filter two_`). Each
guest is built and run on its own thread through the library API only (`Vm::boot_linux_with_config`, `Vm::run`).

## 1. Results

| Run | What | Result | Durations |
|---|---|---|---|
| 1 | Guests A and B, builtin sleeper, no net, both boot at once and a barrier holds each until both have booted or failed | A powered off; **B failed at boot** | boot 84.68 ms and 95.83 ms; A ran 11.53 s (41223 exits); whole test 12.34 s |
| 2 | Same, B started 3000 ms after A (A already running) | A powered off; **B failed at boot** | boot 82.20 ms and 83.76 ms; A ran 12.71 s; whole test 12.83 s |
| 3 | Same, B started 20000 ms after A (A had powered off and its `Vm` was dropped) | **both powered off** | A boot 164.70 ms, ran 13.55 s; B boot 138.11 ms, ran 17.84 s; whole test 38.07 s |
| 4 | Two bare partitions (no vCPU, no guest), A maps 256 MiB, then B is made and maps | B refuses every mapping (table 2) | 0.09 s |
| 5 | Two bare partitions, B maps first, then A; then B dropped and a third, C, maps | the mapping that came second was refused (table 3) | 0.20 s |

The first failure, verbatim (runs 1 and 2, guest B):

    WHvMapGpaRange failed: 0xc0370008 / Platform("WHvMapGpaRange", HResult(-1070137336))

In run 1 the stage that failed is the mapping of guest RAM: `WHvCreatePartition`, the property calls and `WHvSetupPartition` of B all
succeeded (the failure is at `WHvMapGpaRange`, the call after setup in `Vm::boot_linux_configured`). In every run where B failed, A was
unaffected and powered off normally (`ending GuestPoweredOff`).

Run 4, bare partitions (no thread difference: all on one thread):

| Step | Result |
|---|---|
| A create, one processor, setup, map 256 MiB at 0 | Ok |
| B create, one processor, setup | Ok |
| B map 4 KiB at 0 | Err(HResult(-1070137336)) = 0xC0370008 |
| B map 1 MiB at 0x1000000 | same error |
| B map 256 MiB at 0x4000_0000 | same error |
| B map 256 MiB at 0 again | same error |

Run 5, bare partitions, 4 KiB mappings:

| Step | Result |
|---|---|
| A and B created, one processor, setup | Ok, Ok |
| B map 4 KiB at 0 (A has mapped nothing) | Ok |
| A map 4 KiB at 0 (after B) | Err(HResult(-1070137336)) = 0xC0370008 |
| B dropped; C created and set up; C map 4 KiB at 0 (A alive and unmapped) | Ok |

## 2. Reading of the results

* **Two partitions can exist at once in one process**: two `WHvCreatePartition` and two `WHvSetupPartition` succeeded in runs 1 to 5.
* **Only one of them can hold a `WHvMapGpaRange` mapping at a time.** The first partition of the process to map keeps it; a second
  partition's map is refused whatever the size, address or thread (runs 1, 2, 4, 5). The slot is not "the first partition made": in
  run 5 B (made second) mapped and A (made first) was refused. It is released when the holder is dropped (run 5 step 4, and run 3,
  where B booted after A's `Vm` was gone). That the refusal is about the process, rather than about the host's total, is **unconfirmed**:
  a second process was not started, because the owner's approval covers one process.
* The cause is **unconfirmed**. The code is `0xC0370008`; from memory it is in the range of the virtualization-infrastructure driver's
  statuses and may mean a partition-already-exists condition, but that was not read from a source and `docs/sources.md` has none for it.
  `WHvMapGpaRange` is documented to take a partition handle and a memory range only; nothing here explains a per-process limit.
* Nothing in `hvworker-vm` was changed or needs changing to see this; whether a library change could avoid it (for example another
  allocation of the backing memory, or a different map call) is not known. Candidates not tried: allocating the guest memory
  differently, an unmap of the first partition between the two maps, and mapping before `WHvSetupPartition`. None is possible
  without editing `crates/hvworker-vm/src/**` or `hvworker-sys`, which this experiment was told not to do.

## 3. What was not run

* The two net-probe runs (both guests with virtio-net on one switch, with the peer and without it) are written
  (`two_guests_on_one_switch_both_get_arp_dhcp_and_echo_from_the_peer`, `..._without_a_peer_see_each_others_broadcasts`) but were **not
  run**: the second guest cannot be made while the first holds the mapping, so they would stop at the same error. No switch ledger
  (frames in and out per port, flooded counts, MAC table entries) was measured and none is claimed.
* A guest-to-guest exchange was not attempted for a second reason. `hvworker_vm::initrd_net::net_probe_initrd()` takes no parameters:
  the probe's own IP (10.0.2.15), the target IP of its ARP request and ICMP echo (10.0.2.2) and the destination MAC are constants
  of the hand-assembled program, and the kernel is not given an address, so a second probe guest would not answer an ARP request. Its
  source MAC is read from the interface (`SIOCGIFHWADDR`), so distinct MACs per guest (`PciExtras::net_mac`, which
  `pci_host.rs` documents for two hosts on one switch) would work for the peer exchange. A guest-to-guest ARP needs a probe with
  configurable addresses, or a responder initrd: a new `hvworker-vm` source file, which was out of bounds.
* The harness has a stagger switch for the two-guest tests: `HVWORKER_TWO_GUESTS_STAGGER_MS` (unset or 0: both boot at once with a
  barrier; otherwise B starts that many milliseconds after A, with no barrier).

## 4. Verdict

Two partitions in one process: **not usable on this host as the library builds a guest today.** Both can be created and set up, but the
second cannot map its RAM while the first holds a mapping (`0xC0370008`), so two guests cannot run at the same time; they can run one
after the other in one process (run 3). Network experiments with two guests on one switch need either two processes (not approved, and
the in-process switch would not be shared) or a way to map for the second partition that this experiment did not find.
