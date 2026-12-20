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


## 5. Follow-up: what 0xC0370008 is and which mapping variants were tried (2026-12-19, HEAD 45b61ee)

The owner approved two partitions in one process for these experiments (same envelope for each: 256 MiB at most, 1 processor, at most
60 s, no disk, no network). Scratch only: the experiments are one stand-alone program outside the repository
(`D:\temp\claude\s\783438191693\scratchpad\p2exp\src\main.rs`, 13 variants, its own `Cargo.toml`, calls `WinHvPlatform` and `kernel32`
directly because `hvworker-sys` is the only crate allowed `unsafe` and its API cannot express most variants). No file of the repository
except this one and `docs/regression-2026-12-19.md` was changed. Every variant ran as its own short process, one process at a time, with
no guest code and no virtual processor run (variant 8 creates one and does not run it), and a `tasklist` check for strays first.

### 5.1 What the code means (source)

**Read in place, 2026-12-19, from the Windows SDK 10.0.26100.0 header
`C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared\ntstatus.h`, lines 23716 to 23722:**

    // MessageId: STATUS_VID_PARTITION_ALREADY_EXISTS
    // MessageText:
    // Cannot create the partition for the virtualization infrastructure driver because another partition with the same name already exists.
    #define STATUS_VID_PARTITION_ALREADY_EXISTS ((NTSTATUS)0xC0370008L)

`shared\winerror.h` line 53512 has the same value as `ERROR_VID_PARTITION_ALREADY_EXISTS`. The `STATUS_VID_*` block of that header
(from line 23653) is the status range of the virtualization infrastructure driver ("VID"); `0xC0370009` is the neighbouring
`STATUS_VID_PARTITION_DOES_NOT_EXIST`. This confirms what the first write-up only recalled: the code is the VID's "another partition with
the same name already exists". What it does **not** say is why `WHvMapGpaRange` returns a partition-creation status, or what "the same name"
is (a per-process object name, an object the first mapping creates, or something else): the header gives message text only.
**Unconfirmed**: the mechanism. The `primarysource` catalogue has nothing on it: `msdocs_search` for `WHvMapGpaRange`,
`STATUS_VID_PARTITION_ALREADY_EXISTS`, `WHV_E_ HV_STATUS error codes WinHvPlatform` and `Windows Hypervisor Platform partition map GPA
range` found no page about the platform (only unrelated hits), and `openspecs_search` for `STATUS_VID_PARTITION_ALREADY_EXISTS 0xC0370008`,
`STATUS_VID_` and `STATUS_HV_OBJECT_IN_USE` (exact) returned nothing. No TLFS and no `hvspec` collection is served (`primarysource_collections`
lists neither), and `WinHvPlatform.h` documents no limit on mappings. `docs/sources.md` should list the SDK header as the source of this
code (not edited here).

### 5.2 Variants (bare partitions, tiny memory, all in one process)

How `hvworker-sys` allocates: `GuestMemory::new` calls `VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)` once per
`GuestMemory`, so each partition's guest RAM is already a separate allocation (base 64 KiB aligned by the allocator), and `map_gpa` calls
`WHvMapGpaRange(handle, base, gpa, size, 7)` after `WHvSetupPartition`. A and B below are two partitions in one process; "holds" means has
a mapping. `Err 0xC0370008` is `0xC0370008` verbatim. Partition creation, the processor-count property and setup succeeded in every variant.

| Variant | What was changed | Result, verbatim |
|---|---|---|
| v0 baseline | A maps 4 KiB at 0; B created and set up, maps 4 KiB at 0 | A `Ok`; B `Err 0xC0370008` |
| v1 map before setup | `WHvMapGpaRange` before `WHvSetupPartition` (A and B), then again after | before setup: `Err 0x80070006` (invalid handle, both partitions); after setup: A `Ok`, B `Err 0xC0370008` |
| v2 unmap A first | A maps; B maps (refused); **A calls `WHvUnmapGpaRange`**; B maps; A maps again; B unmaps; A maps | B while A holds `Err 0xC0370008`; A unmap `Ok`; **B after A unmapped `Ok`**; A again while B holds `Err 0xC0370008`; B unmap `Ok`; **A after B unmapped `Ok`** |
| v3 alignment | B's host address 4 KiB aligned but not 64 KiB (base + 0x11000), 2 MiB aligned (base + 2 MiB), and a separate 64 KiB `VirtualAlloc` of 64 KiB size, at GPAs 0, 0x200000, 0x100000 | all three `Err 0xC0370008` (A: 64 KiB aligned, `Ok`) |
| v4 file-mapping backing | A and B each backed by `CreateFileMappingW(INVALID_HANDLE_VALUE)` + `MapViewOfFile` (pagefile-backed section), then B again with `VirtualAlloc` | A `Ok`; B (view) `Err 0xC0370008`; B (`VirtualAlloc`) `Err 0xC0370008` |
| v5 other GPAs | B at 0x1000, 0x10000, 0x100000, 0x10000000, 0x100000000, 0x8000000000 while A holds 0 | all six `Err 0xC0370008` |
| v6 properties | `ExtendedVmExits` (code 1) = 0 on A and = 3 on B, set before setup, ProcessorCount 1 | A `Ok`; B `Err 0xC0370008` |
| v7 same backing | B maps the very host address A mapped | `Err 0xC0370008` |
| v8 vp before map | `WHvCreateVirtualProcessor(0)` on each partition before mapping | both vp creations `Ok`; A map `Ok`; B map `Err 0xC0370008` |
| v9 flags | R, RW, RX, RWX in turn on A at 0 and on B at 0x10000, unmapping both between rounds | A `Ok` each time; B `Err 0xC0370008` each time; all unmaps `Ok` |
| v10 threads | B created, set up and mapped on a second thread while A's thread lives | `Err 0xC0370008` |
| v11 `WHvMapGpaRange2` | the same map with a process handle: `GetCurrentProcess()` (-1) and a real handle from `OpenProcess(PROCESS_ALL_ACCESS)` on the own pid | A (pseudo handle) `Ok`; B pseudo `Err 0xC0370008`; B real `Err 0xC0370008`; after A's unmap, B real `Ok` |
| v12 APIC mode | `LocalApicEmulationMode` (code 0x1005) = 1 on both before setup | A `Ok`; B `Err 0xC0370008` |
| v13 real sizes | B maps 256 MiB first, then A maps 256 MiB; B unmaps; A maps again | B `Ok`; A `Err 0xC0370008`; B unmap `Ok`; A after `Ok` |

Not tried, as instructed or because they need more than the approval covers: `MEM_LARGE_PAGES` (needs a privilege), a second process,
`WHvPartitionPropertyCodeSeparateSecurityDomain` or the other security-related properties, and anything that changes host state.

### 5.3 Findings

* **No variant let two partitions hold a mapping at once** (13 variants, 27 refused maps): not the order of setup and map, not the
  size, the alignment, the GPA, the access flags, the backing (`VirtualAlloc`, a pagefile-backed section, the same address, a view),
  the thread, a created virtual processor, the properties tried, the APIC mode, nor `WHvMapGpaRange2` with a process handle. So **step (c)
  does not apply**: no change was found to report for the library.
* **New fact: the slot is the mapping, not the partition.** In v2, v11 and v13 the second partition's map succeeded as soon as the first
  partition had called `WHvUnmapGpaRange` for its range, with both partitions still alive and set up; and the first partition could not map
  again while the second held a mapping. The earlier reading (the slot is released when the holder is dropped) was true but not the whole of it.
  In-process that allows the two partitions to take turns, which is no use to two running guests whose RAM must stay mapped.
* It does not depend on which partition came first (v13: B first, A refused) and the 4 KiB mapping is refused as firmly as a 256 MiB one.
* Mapping before `WHvSetupPartition` is not an option (`0x80070006`, invalid handle) for either partition.

### 5.4 Unconfirmed (what was not and could not be settled)

* The mechanism: why a map reports "a partition with the same name already exists" (section 5.1 gives the message, not the cause).
* Whether the limit is per process or per host. Only one process was used, as approved. If it were per host, the first mapping of any
  partition anywhere on the host would be refused while another process holds one; the first mappings of this run all succeeded, but other
  agents' test processes were on the host (see `docs/regression-2026-12-19.md` section 5.1) and whether any of them held a mapping at the time is not known.
* The host's Hyper-V state: whether it is a property of this host's configuration or of the Windows build (10.0.26300), a host with
  other virtual machines running (`vmwp` processes of others were present throughout), or a policy. No such setting was read or changed.
* Whether a library change could avoid it, beyond the variants above (a single partition per process is the only arrangement shown to work).

### 5.5 Verdict update

Unchanged: two guests alive at once in one process are not possible on this host with `WHvMapGpaRange`/`WHvMapGpaRange2` as tried;
sequentially they are. The `0xC0370008` is the VID's `STATUS_VID_PARTITION_ALREADY_EXISTS` (SDK header, read in place). The next
experiment that could say more needs the owner: a second process (per-process or per-host?), and nothing in the repository's source needs to change for it.
