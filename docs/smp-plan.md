# Plan: running the Linux guest on two or more virtual processors

Written 2026-12-19. Research only: no code was written, no partition or VM was started, nothing was downloaded. Nothing here
has been run.

**Status note (2026-12-19, later the same day):** the plan above and below is kept as written. Since then it was run and its two
main open questions were answered: INIT/SIPI needs no host help (section 8 item 1) and the per-VP APIC id and topology problem was
measured and fixed (section 8 item 6, the "Per-VP APIC id" section). The last section, "Result of the first two-processor run", and
`docs/apic-id-notes.md` section 10 hold the measurements; `ROADMAP.md` rows `sys.smp` and `smp.apicid` hold the status.

## Question

`hvworker-vm` refuses `cpus != 1` (`crates/hvworker-vm/src/vm.rs:271`, `VmError::UnsupportedProcessorCount`). The ACPI MADT
builder already lists `cpus` local APICs with APIC id = processor UID = index (`crates/hvworker-boot/src/acpi.rs:103-118`,
test at `acpi.rs:253-267`). What must change to run the booting guest on 2 or more virtual processors (VPs) under WHP with
`LocalApicEmulationMode` xApic, SynIC and the synthetic feature mask 0x4005ff?

## How claims are marked

- **[R]** read in a source, with the reference. Headers: `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\`
  (`WinHvPlatform.h`, `WinHvPlatformDefs.h`; the ask named the `D:` drive, the SDK is on `C:`, as `docs/sources.md` S9 has it).
  Code: paths in this repository.
- **[I]** inferred by reading our code or a header; the behaviour of WHP or Linux behind it is not confirmed.
- **[U]** unconfirmed: from memory, from an unread source, or only measurable by running.

Sources that were **not read**: the `primarysource` server serves neither `linuxdoc` nor a TLFS family
(`primarysource_collections`, 2026-12-19: 37 collections served, no `linuxdoc`, no `tlfs`). `msdocs_search` returned no match for
`HvStartVirtualProcessor`, `WHvRunVpExitReasonX64ApicInitSipiTrap` or `WHvX64RegisterInitialApicId`; `openspecs_search` found
nothing on starting a virtual processor. So **every TLFS fact and every statement about what Linux does is [U] or "not read"**
here. The Learn pages for WHP are not in the catalogue (`docs/sources.md` S3, S6).

## 1. How the guest starts application processors

### Two routes

1. **INIT then SIPI through the local APIC** (the ordinary x86 route): the boot processor (BSP) writes the interrupt command
   register (ICR) of its local APIC with delivery mode INIT, then STARTUP with a vector; the AP begins in real mode at
   `vector << 12`. [U: architecture-manual facts, not in the local sources; the ICR layout and delivery-mode encodings are not
   restated here.]
2. **The Hyper-V hypercall `HvStartVirtualProcessor`** (a TLFS hypercall that gives the AP a full register state). [U: the call
   code and input layout are not recorded anywhere in this repository (`crates/hvworker-hv/src/hypercall.rs` knows codes 0x5C,
   0x5D, 0x95, 0x96, 0xC1 only) and the TLFS is not served by `primarysource`.]

### Which one Linux uses on Hyper-V

**Not read.** `linuxdoc` is not served (`primarysource_collections`), `drivers/hv` and `arch/x86/hyperv` are not available
(`ROADMAP.md` row `src.vmbus-linux`: "`drivers/hv` not available"). From memory only, and therefore [U]: an ordinary Hyper-V
guest starts its APs with INIT/SIPI, and the hypercall route is used by special guest kinds (VTL, confidential guests). The
decisive evidence will be the first SMP run: `RunReport::hypercalls(code)` and the hypercall log
(`vm.rs:360-361`, `hypercall.rs` `LOG_LIMIT` 16) show any call code other than 0x5C/0x5D, and the exit list shows whether an
INIT/SIPI trap arrives.

What the repository does record about the guest: it detected Hyper-V with privilege flags 0x47f, hints 0x228, misc 0x60030, and
"used the enlightened xAPIC" (`ROADMAP.md` row `guest.linux`, first boot) [R as a recorded run result]. Decoding the hints (which
tell the guest to use hypercalls for IPIs and TLB flushes) needs the TLFS: [U]. **Risk [U]:** if the guest sends its IPIs, INIT
and SIPI through the synthetic APIC MSRs (the "enlightened xAPIC") rather than the memory-mapped ICR, whether WHP raises its
INIT/SIPI exit for that write path is not known. The first SMP run decides it; a kernel command-line option that disables the
enlightenment would be the fallback (name not verified).

### Danger already in our code

`HypercallHandler::handle` answers **every** call with status 0 (`crates/hvworker-vm/src/hypercall.rs:49-52`, field comment "Every
call is answered with zero") [R]. If the guest tried `HvStartVirtualProcessor` (or an IPI or flush hypercall), the call would
report success and nothing would happen: the AP would never run and the BSP would wait for it. The only status code recorded in
the repository is `STATUS_INVALID_HYPERCALL_CODE` = 0x0002 (`crates/hvworker-hv/src/hypercall.rs:35`) [R]. Plan: log unknown call
codes loudly and answer an unimplemented one with 0x0002 once SMP runs, so a guest that probes with a fallback falls back
[U: that Linux falls back].

## 2. What WHP does with INIT and SIPI when local APIC emulation is on

Read in the headers:

- Local APIC emulation modes: `WHvX64LocalApicEmulationModeNone`, `XApic`, `X2Apic` (`WinHvPlatformDefs.h:2704-2709`); the
  property code is 0x1005 (`:2228`) [R]. `vm.rs:25` passes 1 = xApic [R].
- Exit reasons (`:2805-2832`): `WHvRunVpExitReasonX64Halt` 0x8, `X64InterruptWindow` 0x7, `X64ApicEoi` 0x9,
  `SynicSintDeliverable` 0xA, `X64ApicSmiTrap` 0x1004, `Hypercall` 0x1005, **`X64ApicInitSipiTrap` 0x1006**,
  `X64ApicWriteTrap` 0x1007, `Canceled` 0x2001 [R]. The prototype's `run.rs` already uses 0x2, 0x8, 0x1005, 0x2001
  (`crates/hvworker-sys/src/run.rs:44-51`).
- The INIT/SIPI exit is optional: `WHV_EXTENDED_VM_EXITS` has `X64ApicInitSipiExitTrap` ("WHvRunVpExitReasonX64ApicInitSipiTrap
  supported", `:1498`) [R]. Counting the bitfield (`:1488-1513`): CpuidExit 0, MsrExit 1, ExceptionExit 2, RdtscExit 3,
  ApicSmiExitTrap 4, HypercallExit 5, **ApicInitSipiExitTrap 6**, ApicWriteLint0 7, Lint1 8, Svr 9, UnknownSynicConnection 10 [I:
  consistent with the prototype's `EXITS = (1<<5)|(1<<10)` = 0x420, `vm.rs:28`, whose comments name bits 5 and 10]. So the
  value to request is 0x420 | 0x40 = **0x460** [I].
- Its payload is only the ICR: `WHV_X64_APIC_INIT_SIPI_CONTEXT { UINT64 ApicIcr; }` (`:3356-3361`), member `ApicInitSipi` of the
  exit union (`:3417`) [R]. The exit context has **no VP index** (`WHV_RUN_VP_EXIT_CONTEXT`, `:3390-3428`; `WHV_X64_VP_EXIT_CONTEXT`
  holds ExecutionState, InstructionLength, Cr8, Cs, Rip, Rflags, `:2886-2896`) [R]: the monitor must know which VP's thread
  made the call. The exit is delivered to the VP that wrote the ICR [U: not stated in the header; it is the natural reading].
  Our `ExitContext` decode keeps `union_words[0..8]`, so `union_words[0]` would be the ICR (`run.rs:186-188`, `decode`) [I].
- The monitor can also inject: `WHvRequestInterrupt` (`WinHvPlatform.h:248`) with `WHV_INTERRUPT_CONTROL` (`WinHvPlatformDefs.h:
  3464-3473`: Type 8 bits, destination mode, trigger mode, target VTL, `UINT32 Destination`, `UINT32 Vector`) and interrupt types
  including `WHvX64InterruptTypeInit` = 5 and `WHvX64InterruptTypeSipi` = 6 (`:3442-3450`) [R].
- Register names of interest: `WHvX64RegisterInitialApicId` 0x200C (`:133`), `WHvX64RegisterApicId` 0x3002 (`:231`),
  `WHvX64RegisterApicIcr` 0x3030 (`:264`) [R].

**Not in the headers [U]:**
- What WHP does with INIT/SIPI when the trap bit is **not** set (it may start the AP itself, or ignore the SIPI).
- Whether a VP that was created but not yet sent a SIPI can be run (sits in a wait-for-SIPI state) or whether
  `WHvRunVirtualProcessor` must not be called until the host decides.
- Whether the trap carries INIT and SIPI as two separate exits, and what register state the target VP has afterwards (real mode
  with `CS` base = vector << 12, or untouched). If WHP leaves it to the host, the host sets CS, RIP and the real-mode state
  with `set_registers` before running the AP.
- The ICR's destination field in xApic mode (APIC id in the top byte of the 64-bit value is the architecture manual's layout
  [U]).

**Plan:** try the cheapest experiment first, as the owner permits: (a) request no INIT/SIPI trap, create both VPs, run only
VP 0 and see whether the guest brings up the AP by itself (the guest log will say); (b) if not, request 0x460, handle exit
0x1006 by decoding the ICR, and on a SIPI set the AP's registers and start its thread. Both are small; the choice is made by
the result, not guessed here.

### Per-VP APIC id

**Answered 2026-12-19 (measured, `docs/apic-id-notes.md` section 10).** `InitialApicId` and `ApicId` read 0 for VP 0 and 1 for VP 1 with no
write, so the MADT (APIC id = VP index) was right. What was wrong was WHP's topology CPUID leaves (HTT clear, no core count), which made
the guest count two packages. The fix is a partition-wide CPUID override (`hvworker_hv::cpuid::topology_overrides`, property 0x100D,
set before `WHvSetupPartition`); per-VP `VpSpecific` entries are rejected at setup with 0xC035000E. The text below is the original plan.

- There is **no APIC-id partition property** and no per-VP creation parameter for it: `WHvCreateVirtualProcessor(Partition,
  VpIndex, Flags)` and `WHvCreateVirtualProcessor2(..., WHV_VIRTUAL_PROCESSOR_PROPERTY*, count)` (`WinHvPlatform.h:154-169`),
  whose only property code is `WHvVirtualProcessorPropertyCodeNumaNode` (`WinHvPlatformDefs.h:4239-4253`) [R, negative
  finding: a search for "ApicId" in `WinHvPlatformDefs.h` finds only lines 133 and 231].
- The only handles are the registers `InitialApicId` (0x200C) and `ApicId` (0x3002) [R]. Whether either is writable before the
  first run, and what each VP's default is, is [U]. The MADT says APIC id = VP index (`acpi.rs:112`). **First check, no run of
  a guest needed beyond the capability the prototype used:** after `create_vp(1)`, read `InitialApicId` and `ApicId` of both VPs
  with `get_registers` and compare with the MADT; if they differ, set `InitialApicId` (if allowed) or change the MADT to what
  WHP reports.
- Capability bits worth querying, not yet queried: `WHV_CAPABILITY_FEATURES.LocalApicEmulation` (`:1449`), `ApicRemoteRead`
  (`:1457`) and `VpHotAddRemove` (`:1464`) [R as declarations].
- Partition property `ProcessorCount` is 0x1fff, a `UINT32` (`:2249`, `:2762`); `Partition::set_processor_count` already uses
  it (`crates/hvworker-sys/src/lib.rs:127,161`), and `vm.rs:290` passes `cpus` [R]. Setting it twice returned E_INVALIDARG
  (`ROADMAP.md` `sys.bindings`).

## 3. Threading model

### What exists today

One thread runs `WHvRunVirtualProcessor` (`Vm::run_loop`, `vm.rs:400-429`); a second, scoped thread calls
`Canceller::cancel(0)` every 50 ms ("tick", `vm.rs:35,385-392`) so the loop can poll the rings and the deadline [R]. All state is
owned by `Vm` and used through `&mut self`. `Partition` holds a raw pointer, `GuestMemory` a raw pointer, and `Canceller` a
`usize` copy of the handle (`run.rs:405-408`); the only thing that is already used across threads is the cancel call [R].

### Target model (proposed)

- **One host thread per VP**, each looping on `WHvRunVirtualProcessor(vp)` (`WinHvPlatform.h:180-185`) and handling its own exits.
  An AP thread starts when the AP is started (after the SIPI), or all start at once if the experiment in section 2(a) shows
  WHP parks an unstarted VP [U].
- **Cancel and wake:** `WHvCancelRunVirtualProcessor(Partition, VpIndex, Flags)` is per VP (`WinHvPlatform.h:187-193`) [R]; a
  cancelled run returns exit 0x2001 with `WHV_RUN_VP_CANCELED_CONTEXT` (`:3225-3242`) [R]. At the deadline, a flag is set and
  every VP is cancelled; each thread returns; threads are joined before the partition drops. Today's 50 ms tick exists so one
  thread can poll the rings; with threads, **one** service thread (or the message VP's thread, see below) should do the polling
  and the periodic cancel should cancel only VPs that need waking, not all.
- **Targeting a SynIC message or event flag at a VP:** both host calls take the VP index. `WHvPostVirtualProcessorSynicMessage`
  (`WinHvPlatform.h:633`; our `Partition::post_synic_message(vp, sint, ...)`, `run.rs:236`) and `WHvSignalVirtualProcessorSynicEvent`
  with `WHV_SYNIC_EVENT_PARAMETERS { UINT32 VpIndex; UINT8 TargetSint; WHV_VTL TargetVtl; UINT16 FlagNumber; }`
  (`WinHvPlatformDefs.h:4039-4045`; `signal_synic_event(vp, sint, flag)`, `run.rs:305`) [R]. Our code **hard-codes VP 0**: `vm.rs:437`
  (`post_synic_message(0, SINT, ...)`) and `vm.rs:464` (`signal_synic_event(0, 2, relid)`) [R]. The per-VP message and event-flag
  pages can also be read through VP state types `WHvVirtualProcessorStateTypeSynicMessagePage` / `...EventFlagPage`
  (`WinHvPlatformDefs.h:3669-3689`) [R as declarations; use not tried].
- **Which VP gets a message:** the VMBus connection has one message VP, given by the guest in INITIATE_CONTACT
  (`InitiateContact.target_vcpu` at +0xC, `crates/hvworker-vmbus/src/message.rs:87-91`) [R]; `Host::handle` ignores it today.
  Host-to-guest channel messages (version response, offers, GPADL created, open result) go to that VP's SINT 2 message slot.
  Whether the guest keeps using VP 0 for messages even on SMP is [U] (the Linux docs say one SINT per CPU, `ROADMAP.md`
  `src.vmbus-linux`; which CPU is the message CPU was not read).
- **Which VP gets a channel's event flag:** the guest's OPEN carries `target_vcpu` at +0x14 (`message.rs:258-259,275,287`;
  `docs/vmbus-observed.md` line 36) [R]. `Host::handle` stores the whole `Open` in `OpenChannel` (`host.rs:124-128`), so
  `host.channels()[i].open.target_vcpu` is available [R]. Signal that VP: `signal_synic_event(open.target_vcpu, SINT, relid)`
  (the prototype's flag number is the relid, `vm.rs:464`) [R]. That the guest reads the event-flag page of the *target* CPU is [U].
  Linux may pick a non-zero target CPU for a channel once more CPUs are online [U]; with 2 vCPUs the test must therefore log
  `target_vcpu` of each open.
- **Guest to host signals** (HvSignalEvent, hypercall exit) arrive on whichever VP's thread issued the call; the exit handler
  runs there.

### What has to become thread-safe

Each item below is a place where today's code assumes one thread; all are [R] unless marked.

| Item | Where | Problem | Change |
|---|---|---|---|
| `Vm::run` / `run_loop` | `vm.rs:381-429` | one loop, `&mut self`, VP 0 hard-coded in `run_once(0)`, `io_exit`, `hypercall_exit` (`set_registers(0, ...)` at `vm.rs:481,507`) | thread per VP; pass `vp` into every exit handler |
| Shared monitor state | `vm.rs:213-228`: bus, hypercalls, host, channels, outbox, results, vmbus_log, exits, ticks | mutated from every exit | one `Mutex<Shared>` taken only while handling an exit or a service pass; **never held across `WHvRunVirtualProcessor`** |
| `Rc<dyn Clock>` | `vm.rs:217`, `bus.rs:68`, `devices.rs:66`; `ManualClock` uses `Cell` (`clock.rs:43`) | `Rc` and `Cell` are not `Send`/`Sync` | `Arc<dyn Clock + Send + Sync>`; `ManualClock` on an atomic or a mutex. **Public signature change** of `boot_linux_with_clock` (`vm.rs:263-270`): owner decision |
| UART 16550 | `devices.rs:10-61` | `write(&mut self)` appends to one `Vec`; any CPU may print | behind the shared lock; output stays in arrival order |
| PIT / port 0x61 | `devices.rs:65-165` | stateful (`write_high`, `read_high`, `latched`, `toggle`); a two-byte count load or read must not interleave | behind the shared lock; calibration is done by the BSP only in practice [U] |
| `PortBus` counters | `bus.rs:57-63,117-126` | `BTreeMap` counts | behind the same lock |
| `HypercallHandler` | `hypercall.rs` | counts and log | behind the same lock |
| VMBus `Host` | `hvworker-vmbus/src/host.rs:47-52,95` | `handle(&mut self)`; GPADL table and channel list | same lock; one connection |
| Outbox and `post_next` | `vm.rs:223,431-456` | **one** queue posted to VP 0 SINT 2; a post fails while the guest still holds the previous message in the slot (`docs/linux-guest-plan.md` "VMBus handshake result") | queue **per VP** (messages carry their target VP); retry on the VP's own exits; the message-slot-free signal (EOM) is the real retry trigger [U: EOM handling not built, `ROADMAP.md` `hv.interface`] |
| `service_channels` | `vm.rs:458-476` | polls every channel's rings through `Mem(&mut self.memory)` | run only from the service thread, under the lock; signal each channel's own target VP |
| Guest memory | `run.rs:67-131`: `read(&self)`, `write(&mut self)`, raw pointer | guest VPs write RAM concurrently with host reads anyway; the `&mut` API cannot be shared across threads | `unsafe impl Send/Sync` and `&self` copy methods **inside `hvworker-sys`** (the only crate allowed `unsafe`, `AGENTS.md`); ring reads are already tolerant of a moving guest because the prototype ran them while the VP was cancelled, which is no longer true: **a race the ring code must tolerate [I]**. Atomic-width reads of ring indices are advisable [U] |
| `Partition` / `Canceller` | `lib.rs:134-136`, `run.rs:405-418` | raw handle, `!Send` | `unsafe impl Send + Sync` in `hvworker-sys` once WHP's thread rules are confirmed |
| Drop order | `vm.rs:213-215` | partition dropped before memory | join all VP threads first, then drop partition, then memory |

Whether WHP allows calls such as `WHvPostVirtualProcessorSynicMessage`, `WHvSignalVirtualProcessorSynicEvent`, register
get/set on a VP **while another thread is inside `WHvRunVirtualProcessor` for that same VP** is [U] (the Learn text is not in the
catalogue). The prototype only posted between runs on the running thread (`vm.rs:402-405,437`); only cancel is known to work
from another thread (`vm.rs:385-392`, `run.rs:413-417`). The safe design that avoids the question: other threads put the message
in a per-VP mailbox and cancel that VP; the VP's own thread posts it before its next run.

## 4. CPUID and MSR items that differ per VP

- **`VP_INDEX` MSR 0x40000002**: "unique per virtual processor" (`crates/hvworker-hv/src/msr.rs:8`, citing HVREQ and TLFS 6.0b
  4.2.2: a project note, [R as the project's recorded reading], not re-read through `primarysource`). The hypervisor serves it; VP 0 reads 0
  (`ROADMAP.md` `feas.synic`). That VP 1 reads 1 is [U]; check it in the test with a guest read or from the Linux log (the guest
  uses it to map CPU to VP [U]). The synthetic feature bit "VP index" is in the mask (`vm.rs:29-31`, comment "VP index"); the
  mask's bits above 8 (0x4005ff has bit 10 and bit 22 set) are not named in the repository: [U].
- **Synthetic privileges (leaf 0x40000003)** "must be the same on every virtual processor" (`hvworker-hv/src/cpuid.rs:108-110`,
  HVREQ) [R as recorded]: the partition-wide feature property already guarantees it.
- **`SCONTROL`, `SIMP`, `SIEFP`, `SINT0-15`, `EOM`, `STIMER0-3`** are per VP (`msr.rs:13-30`, TLFS 6.0b 11.8, 12.x as recorded) [R as
  recorded]. Linux programs them on each CPU as it comes up, with its own per-CPU pages; nothing in the host has to be
  duplicated, but **every VP's SIMP page is a distinct guest page**, and the first host post to a VP whose guest has not yet
  enabled SynIC will fail [I]; the host must not post to an AP before it has run.
- **`HYPERCALL` and `GUEST_OS_ID`** are partition-wide (`msr.rs:3-7`) [R as recorded]; each AP writes nothing there [U].
- **APIC id in CPUID leaf 1 (EBX bits 31:24) and in leaf 0xB (EDX = x2APIC id)** and the logical-processor count in leaf 1
  (EBX 23:16) and leaf 4: architecture-manual facts [U]. Whether WHP returns the right per-VP values from its own CPUID
  emulation is [U]. If not, the monitor can override: the partition property `WHvPartitionPropertyCodeCpuidResultList2`
  (0x100D, `WinHvPlatformDefs.h:2240`) takes `WHV_X64_CPUID_RESULT2 { Function, Index, VpIndex, Flags, Output, Mask }` with the
  flag `WHvX64CpuidResult2FlagVpSpecific` = 2 (and `...SubleafSpecific` = 1) (`:2624-2653`) [R]; or request CPUID exits
  (`X64CpuidExit`, bit 0, context `WHV_X64_CPUID_ACCESS_CONTEXT` with `DefaultResultRax/Rcx/Rdx/Rbx`, `:3014-3025`) [R] and patch the
  result per VP. Both cost an exit or setup per CPUID; ordering and bit 0 of the extended-exit mask are decisions for the first
  run. `hvworker-sys/tests/cpuid.rs` already reads CPUID from a guest and is the model for a two-VP check.
- **Local APIC state** (`APIC_ID` 0x3002, `APIC_VERSION`, `LVT`, `INIT_COUNT`...) is per VP and lives in WHP when emulation is on
  (`WinHvPlatformDefs.h:230-274`) [R]. The guest's software-enable (SVR write, `ROADMAP.md` `hv.interface`) must be done by each AP,
  and by itself.
- **MTRR and PAT**, `TSC_ADJUST`: Linux checks TSC synchronisation between CPUs when bringing up an AP. Whether the check passes
  in a WHP guest is [U]; the Hyper-V MSR clocksource was used on the BSP (`ROADMAP.md` `guest.linux`), so a TSC "unstable" message
  is survivable.

## 5. Changes by crate (order of work)

1. `hvworker-sys` (the only `unsafe`): `&self` memory access and `Send + Sync` for `Partition`, `GuestMemory`, `Canceller`;
   `cancel(vp)` already takes an index; a decoded `ApicInitSipi` exit (reason 0x1006) with the ICR; `request_interrupt` (WHvRequestInterrupt)
   only if the experiment needs it; constants `EXIT_APIC_INIT_SIPI = 0x1006`.
2. `hvworker-boot`: no change expected; `acpi::build(base, cpus)` and `plan(..., cpus)` already take the count. Check
   `InitialApicId` against the MADT first (section 2). The trampoline for the APs sits in low memory, which the e820 gives the
   guest as RAM from 0x1000 to 0x9F000 (`boot.rs:177`) [R]; whether the kernel finds a free page there under our boot structures
   (zero page, command line, GDT) is [U].
3. `hvworker-vmbus`: carry `target_vcpu` from INITIATE_CONTACT into `Host` (a getter `message_vcpu()`); expose each channel's
   `target_vcpu` (exists). Every returned `HvMessage` is for the message VP. Pure code, unit-testable without a partition.
4. `hvworker-vm`:
   - `Vm::boot_linux*`: remove the `cpus != 1` refusal (`vm.rs:271-273`), keep a bound (for example `1..=8`, owner decision); create
     VPs `0..cpus` after `setup()` and `map_gpa` (`vm.rs:301-307` shows the order for VP 0); set the BSP registers as now; leave APs
     in WHP's reset state until started [U].
   - `Vm::run`: scoped threads, one per started VP, plus the service thread; shared state behind one lock; each exit handler takes
     `vp`; `Ending` becomes first-ending-wins with the VP index in it; `Halt` on an AP must not end the VM (an idle AP halts)
     [U: how WHP reports an idle AP with an emulated APIC: it may block in the run call or return exit 0x8].
   - Hypercall handler: unimplemented codes answered 0x0002 and logged, `HvStartVirtualProcessor` logged by code.
   - Per-VP outbox and posting; event-flag signalling to `open.target_vcpu`.
   - Remove `Rc` from the clock and devices.
5. Add `smp=` to the report: per-VP exit counts, the INIT/SIPI exits seen, per-VP serial lines not needed (one serial port).

## 6. Minimal test plan

In-memory unit tests (no partition, no thread of WHP), each of which must be broken once and seen to fail (`AGENTS.md`):

1. `hvworker-boot`: `plan(..., cpus = 2)` gives a MADT with two enabled local APICs of ids 0 and 1 (extends `acpi.rs:253`), and an
   e820 whose low RAM covers the trampoline range.
2. `hvworker-vmbus`: `Host` records the INITIATE_CONTACT target vCPU; an OPEN with `target_vcpu = 1` is visible in
   `channels()`; the replies are addressed to the message VP.
3. `hvworker-vm`: the refusal test (`vm.rs:588-595`) is replaced by one that `cpus = 2` is accepted by the constructor path that
   needs no partition, and `cpus = 0` or `cpus > max` is refused (the constructor today checks `cpus` before the hypervisor test,
   `vm.rs:271-277`, so this stays partition-free). Hypercall tests: an unknown code returns 0x0002 and is logged; the post and
   signal paths are given a VP index and use it. Shared state: the lock-wrapped bus gets the existing UART, PIT and port tests
   run from two threads against a `ManualClock` (a test that cannot interleave a two-byte PIT load proves nothing, so use a
   barrier).
4. Per-VP outbox: a message for VP 1 is not posted through VP 0 (a recording fake of the post call; the fake needs the post and
   signal calls behind a small trait in `hvworker-vm`, an owner decision because it adds an abstraction to code that uses the
   platform directly today).
5. Exit decode: the ICR from an exit of reason 0x1006 is decoded from `union_words[0]` (a unit test on a hand-built exit
   buffer; extends the decode tests of `run.rs`).

One `#[ignore]` partition test, in `crates/hvworker-vm/tests/smp.rs`, **only with the owner's word in chat** (`PLAN.md` D3):

- 2 vCPUs, 256 MiB, 60 s limit, the host's WSL kernel from `C:\Program Files\WSL\tools` read-only, the in-memory sleeper
  initramfs, the prototype's command line (`crates/hvworker-vm/tests/linux.rs:15`) with no `nosmp` and no `maxcpus`, and exits
  0x420 or 0x460 per the experiment in section 2.
- Before the run: `get_registers` of `InitialApicId` and `ApicId` for both VPs after setup; record them.
- Assertions: the run does not end in `Failed` or `Unhandled`; the serial text contains the kernel's SMP bring-up line naming
  **2 CPUs** (for example the "Brought up" line; its exact text is [U] and must be copied from a real run of the 1-CPU test's
  log, which is in the session scratch folder, not the repository); the existing IC assertions of the 1-CPU test still hold
  (heartbeat reply 2, time sync status 0, four HvSignalEvents; the count may change if a second channel or the event path moves
  and then the assertion is rewritten from what is seen, not guessed); the report shows exits on VP 1 (per-VP counts) so a
  passing run cannot be the BSP alone.
- Run it from `D:\code\hvworker` as `cargo test -p hvworker-vm --test smp -- --ignored --nocapture`, once, then compare the
  processes of the host's other VMs before and after, as every earlier run did (`docs/linux-guest-plan.md` "Host safety").

## 7. Decisions left to the owner

1. Go-ahead to run any SMP partition (D3) and to request the INIT/SIPI exit (0x460) rather than 0x420.
2. The public `Clock` signature: `Rc<dyn Clock>` to `Arc<dyn Clock + Send + Sync>` (breaking for `boot_linux_with_clock`).
3. Locking: one big mutex over all device and VMBus state (proposed, simplest) versus per-device locks.
4. `unsafe impl Send + Sync` for `Partition`, `GuestMemory` and `Canceller` in `hvworker-sys`, and the `&self` memory API, which
   changes a `pub` signature (`write(&mut self)`).
5. The CPU ceiling (`1..=N`) and whether `cpus > 255` is in scope (xApic ids are 8 bits; this plan does not cover x2Apic).
6. If a trait over the platform calls is wanted for the fake used in unit tests.
7. Whether the first SMP run may use kernel parameters that disable the Hyper-V APIC enlightenment or the TSC sync check if the
   plain run fails (names not verified).
8. Whether the TLFS (v6.0b PDF, `docs/sources.md` S10, local copy) may be re-read for `HvStartVirtualProcessor`, the APIC MSRs
   and the hints decode, since `primarysource` does not serve it.

## 8. Unconfirmed claims (collected)

1. Which route Linux uses to start APs on Hyper-V (INIT/SIPI versus `HvStartVirtualProcessor`): not read (`linuxdoc` not served). **Answered by a run, 2026-12-19:** with no INIT/SIPI trap (exits 0x420) the guest brought the second CPU up itself and no start-up hypercall appeared; still not read in the kernel source.
2. The `HvStartVirtualProcessor` call code and input layout: not read (TLFS not served).
3. What WHP does with INIT/SIPI when the trap bit is clear; whether an unstarted VP can run; INIT and SIPI as one or two exits;
   the register state of the AP afterwards; which VP receives the exit. **Partly answered 2026-12-19:** with the trap bit clear WHP's
   local APIC handled INIT and SIPI and the AP ran; the exit counts and register state of the AP were not examined.
4. Whether the Hyper-V-enlightened ICR/EOI MSR path (the "enlightened xAPIC" the guest used) raises the INIT/SIPI exit.
5. The decode of hint bits 0x228 and of mask bits 10 and 22 of 0x4005ff.
6. `InitialApicId`/`ApicId` defaults per VP and whether they are writable; whether WHP produces per-VP leaf 1 and leaf 0xB values. **Answered 2026-12-19
   (read back, `apic.log`):** defaults 0 and 1; leaf 1 EBX[31:24] is per VP, leaf 0xB and 0x1F are all zero; writability was not tried.
7. Whether post/signal/register calls are legal while another thread is inside `WHvRunVirtualProcessor` for the same VP; whether
   the `Partition` handle may be used from several threads; how an idle AP appears (blocked run versus exit 0x8).
8. That `VP_INDEX` reads the VP index on VP 1; which VP the guest names as message VP and as a channel's target VP; that it
   reads the event-flag page of the target CPU.
9. That the guest falls back when a hypercall returns 0x0002.
10. That the AP trampoline and TSC synchronisation checks pass; the exact kernel SMP bring-up message text.
11. The ICR layout and delivery-mode encodings (architecture manuals are not in the local sources).
12. That the extended-exit bit index for the INIT/SIPI trap is 6 (counted from the bitfield order, `WinHvPlatformDefs.h:1488-1513`).

## Result of the first two-processor run (2026-12-19)

The owner told this session in chat to run partition tests without asking each time (2026-12-19). `crates/hvworker-sys/tests/linux.rs`
now takes `HVWORKER_CPUS` (default 1), sets the partition's processor count, creates every VP, runs each application processor on its
own host thread (devices behind one mutex) and cancels all VPs from the watchdog. `Partition` is now `Send + Sync` in `hvworker-sys`
(the only crate that may use `unsafe`). With `HVWORKER_CPUS=2`, xApic emulation, feature mask 0x4005ff and extended exits 0x420 (no
INIT/SIPI trap):

- The guest printed `smpboot: x86: Booting SMP configuration: #1`, `smp: Brought up 1 node, 2 CPUs` and `Total of 2 processors
  activated`. The application processor started with no help from the host: the hypervisor's local APIC emulation handled INIT and
  SIPI. Open question 1 of section 8 (INIT/SIPI versus a hypercall) is answered for this kernel: no start-up hypercall appeared,
  the hypercall codes were still `0x5c` and `0x5d` only. The 0x460 exit mask was not needed.
- The heartbeat and time-sync exchanges still passed on the two-processor guest (the test's assertions held).
- VP 1 made about 436 exits in 60 s, all port I/O to the serial port and nothing else logged.
- The kernel logged `smpboot: CPU 1 Converting physical 0 to logical die 1` and `Max logical packages: 2`: CPU 1's APIC id (or the
  topology leaves) read the same as CPU 0's, so the unconfirmed claim about per-VP APIC ids is a real problem to look at; the guest
  ran regardless. The AMD MSR error also appears once more, on CPU 1's hotplug callback.
- Not changed yet: `hvworker-vm` still refuses more than one processor, VMBus messages and event flags still go to VP 0.

### Update (2026-12-19, later)

- **The APIC id and topology problem above is resolved.** The cause was WHP's CPUID leaves, not the APIC ids (`docs/apic-id-notes.md`
  section 10). With the topology overrides, `two_processors_boot_and_exchange_ic` (through `hvworker-vm`) passed with `Brought up 1 node,
  2 CPUs` and `Max logical packages: 1`, with no `Converting physical` line; exits per vp [42989, 200].
- **`hvworker-vm` now accepts 1 to 8 processors**, so the sentence "Not changed yet: `hvworker-vm` still refuses more than one
  processor" no longer holds. VMBus messages and event flags still go to VP 0 (`vmbus: connection target vcpu 0`).
- Section 7 item 1 (the INIT/SIPI exit, 0x460) was not needed for this kernel.
