# How a second virtual processor is started under WHP (xApic emulation), measured 2026-12-20

The owner approved running the ignored partition tests without asking and widening the envelope (2026-12-20). This note records what
the SDK headers say, four attempts on a real partition (`crates/hvworker-sys/tests/smp.rs`, four `#[ignore]` tests), what they show,
and the plan for a later pass that makes a Multiboot guest bring up its second processor. Nothing in `crates/hvworker-vm/src`,
`hvworker-chipset` or the command-line program was edited by this pass.

## Why `--cpus 2` showed no exit on processor 1

`docs/multiboot-cli-real-run-2026-12-20.md` ended with `exits per vp: [31, 0]`. The answer is below: **a freshly created virtual
processor other than processor 0 is created suspended (`InternalActivityState` = 1, `StartupSuspend`), and `WHvRunVirtualProcessor`
on it blocks, with no exit, until it is started by an INIT then SIPI or by clearing the suspend bit.** The test kernel never sent
either, so processor 1 sat blocked until the run was cancelled.

## 1. What the headers say

Headers: `C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\um\` (`WinHvPlatform.h`, `WinHvPlatformDefs.h`,
`WinHvEmulation.h`), read in place; `docs/sources.md` S9. Line numbers are those of `WinHvPlatformDefs.h`.

- Emulation modes `WHvX64LocalApicEmulationModeNone`, `XApic`, `X2Apic` (`:2704-2709`); property `LocalApicEmulationMode` = 0x1005
  (`:2228`). The monitor passes 1 (xApic) (`vm.rs`, `LOCAL_APIC_EMULATION_MODE`).
- `WHV_INTERNAL_ACTIVITY_REGISTER` (`:1212-1225`, 8 bytes): bit 0 `StartupSuspend`, bit 1 `HaltSuspend`, bit 2 `IdleSuspend`. Its
  register name is `WHvRegisterInternalActivityState` = **0x80000005** in the x64 table (`:318`; the 0x00000004 at `:822` is in the
  other architecture's table). The comments in the header say nothing about what sets or clears the bits.
- Extended exits, `WHV_EXTENDED_VM_EXITS` (`:1488-1513`): bit 0 CPUID, 1 MSR, 2 exception, 3 RDTSC, 4 `X64ApicSmiExitTrap`, 5 hypercall,
  **6 `X64ApicInitSipiExitTrap`** ("WHvRunVpExitReasonX64ApicInitSipiTrap supported", `:1498`), 7 to 9 APIC write traps (LINT0, LINT1,
  SVR). The monitor's `EXITS` is `(1<<1)|(1<<5)|(1<<10)`; bit 6 is not set. Counting from the bit-field order is how bit 6 was derived;
  the run below confirms it (setting 0x40 produced the trap exits).
- Exit reason `WHvRunVpExitReasonX64ApicInitSipiTrap` = 0x1006 (`:2827`), payload `WHV_X64_APIC_INIT_SIPI_CONTEXT { UINT64 ApicIcr; }`
  (`:3354-3361`), a member of the exit union (`:3417`). The exit context has no VP index.
- `WHvRequestInterrupt` with `WHV_INTERRUPT_CONTROL` (`:3464-3473`); types `WHvX64InterruptTypeInit` = 5 and `WHvX64InterruptTypeSipi` = 6
  (`:3442-3450`).
- **Not in the headers:** a description of a created vCPU's start state, of what INIT or SIPI do, or of the order of events. `WHvEmulatorInterrupt`
  does not exist in `WinHvPlatform.h`, `WinHvPlatformDefs.h` or `WinHvEmulation.h` (0 matches each). A search of the three headers for
  "sipi" and "startup" finds only the lines listed above. Every behaviour below is therefore **measured, not read**; the Learn pages for
  WHP are not in the catalogue.

## 2. The four attempts

Each test makes one partition: two processors, xApic, 64 KiB of guest memory at GPA 0, no device, no disk, no network. The boot
processor (VP 0, when run) is in 32-bit flat protected mode at 0x1000 (`CR0` = 0x11, flat CS/DS/ES/SS) and writes the memory-mapped
xAPIC ICR; VP 1 is expected at real-mode 0800:0000 (0x8000) where it writes 0x42 and 0x43 to port 0x80 and halts. Each processor runs on
its own thread with `run_once`; a watchdog cancels at the deadline. Times are since the start of the attempt and include the cost of
reading registers from another thread (about 22 ms each in the first reads; a measurement artefact, not WHP latency).
Runs: `powershell -File scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter smp_attempt` on a clean `git archive HEAD`
(73127af) copy plus the new file, own `CARGO_TARGET_DIR`. Logs: `D:\temp\hvworker-guest-logs-20261220-122611` (first run, recording) and
`D:\temp\hvworker-guest-logs-20261220-122727` (second run, with the assertions); all four passed both times (4.4 s, 3.1 s, 4.1 s, 3.1 s).
No host process set changed (`vmwp`, `vmmem`, `vmms`, `vmcompute` pids identical before and after; the script prints no warning).

### Attempt 1: a fresh VP 1, registers set by the host, no start event

- `InternalActivityState`: VP 0 = **0x0**, VP 1 = **0x1** (before any run).
- VP 1 as created: `RIP` 0xfff0, `CS` selector 0xf000 base 0xffff0000 limit 0xffff attributes 0x9b, `DS/ES/SS/FS/GS` base 0 limit 0xffff
  attributes 0x93, `CR0` 0x60000010, `CR3` `CR4` `EFER` 0, `RFLAGS` 2, `ApicBase` 0xfee00800, `ApicId` 1, `GDTR`/`IDTR` limit 0xffff.
- The host set `CS` base 0x8000 selector 0x0800, `RIP` 0, `RFLAGS` 2: `Ok(())`. `InternalActivityState` still 0x1.
- Phase a, `run_once(1)` for 2 s: **no exit; cancelled** (`vp 1 run returned canceled (reason 0x2001)` at 2267 ms). No marker.
- Phase b: wrote `WHvRegisterInternalActivityState` = 0 on VP 1: `Ok(())`, read back 0x0. `run_once(1)`: exit #1 at once, reason 0x0002
  (I/O port), rip 0x2, length 2, port 0x80, rax 0x42; after the host advanced RIP, exit #2, port 0x80, rax 0x43; then `hlt`; the state
  afterwards read **0x2** (`HaltSuspend`) and the run was cancelled at the deadline.
- Conclusion: a created VP 1 does not run; clearing `StartupSuspend` by hand starts it at the registers the host gave it.

### Attempt 2: the BSP writes the ICR, no INIT/SIPI trap

Extended exits: none set. VP 0's code writes ICR high 0x01000000 (destination APIC id 1), ICR low 0x00004500 (INIT, level assert), a
0x1000-iteration delay, ICR high again, ICR low 0x00004608 (SIPI, vector 8), then `out 0x81, al` (0x55) and `hlt`.

- VP 0: one exit (port 0x81, rax 0x55, rip 0x1032) at 53 ms; **no exit for the ICR writes.** The access to 0xFEE00300 and 0xFEE00310 raised no
  memory-access exit although nothing was mapped there.
- VP 1: exit #1 at 53 ms, port 0x80 rax 0x42; exit #2 port 0x80 rax 0x43. **The platform started VP 1 on its own**; no exit of any other
  reason, no trap exit (`init/sipi trap exits = 0`).
- Final `InternalActivityState`: VP 0 = 0x2, VP 1 = 0x2 (both halted).
- Conclusion: with xApic emulation and no trap bit, the guest's own INIT and SIPI, written to the memory-mapped ICR, start the
  application processor with nothing for the monitor to do. This matches the Linux run (`docs/smp-plan.md`).

### Attempt 3: INIT/SIPI trap requested (extended exits = 0x40), resume without action, then inject

- VP 0 exit #1: reason **0x1006**, rip 0x1014, instruction length 0, union word 0 = **0x0100000000004500** (the ICR, destination in the high
  dword, INIT).
- VP 0 exit #2: reason 0x1006, rip 0x1030, length 0, union word 0 = **0x0100000000004608** (SIPI, vector 8).
- VP 0 exit #3: port 0x81, rax 0x55. The `rip` of a trap exit is the address **after** the writing instruction (0x1014 = 0x100A + 10 bytes);
  the write has completed; resuming with no register change is correct.
- VP 1: **no exit for 1.5 s.** So with the trap bit set the platform does **not** start the AP: the monitor must.
- At 1503 ms the harness called `WHvRequestInterrupt` from another thread: `request_interrupt(Init, dest 1, vector 0x0)` -> `Ok(())`,
  `request_interrupt(Sipi, dest 1, vector 0x8)` -> `Ok(())` (Sipi 24 ms after Init, no delay requested). VP 1's exit #1 followed at once
  (1548 ms): port 0x80, rax 0x42; then rax 0x43.
- Conclusion: the trap bit hands INIT and SIPI to the monitor as two separate exits carrying the full 64-bit ICR; the documented
  `WHvRequestInterrupt` types 5 and 6 then start the AP. `WHvRequestInterrupt` while VP 1 was blocked in `WHvRunVirtualProcessor` on
  another thread worked.

### Attempt 4: the monitor injects INIT and SIPI, VP 0 never runs, no trap bit

VP 1 blocked in `run_once` from the start (state 0x1). At 333 ms the harness injected `Init` (dest 1, vector 0) then `Sipi` (dest 1,
vector 8): both `Ok(())`; VP 1's exit #1 came 0 ms after the SIPI (port 0x80, rax 0x42), then rax 0x43; final state 0x2.
Conclusion: no guest cooperation is needed; the monitor can start a processor at any time with two `WHvRequestInterrupt` calls, and the
boot processor does not have to have run.

## 3. The register image the AP has when it starts (measured, identical in attempts 2, 3 and 4)

Read at VP 1's first marker exit (after `mov al,0x42` and the `out`, so `RAX` = 0x42 and `RIP` = 2 are the guest's own progress):

| Register | Value after INIT + SIPI with vector 8 |
|---|---|
| `CS` | selector 0x0800, base **0x8000** (= vector << 12), limit 0xffff, attributes 0x9b |
| `DS`, `ES`, `SS`, `FS`, `GS` | selector 0, base 0, limit 0xffff, attributes 0x93 |
| `RIP` | 0 at entry (first instruction at CS:0 = 0x8000) |
| `RFLAGS` | 0x2 |
| `GDTR`, `IDTR` | base 0, limit 0xffff |
| `CR0` | 0x60000010 (CD, NW, ET; PE and PG clear), `CR3` 0, `CR4` 0, `EFER` 0 |
| `ApicBase` (0x2003) | 0xfee00800 (enable bit; the BSP bit is clear) |
| `ApicId` (0x3002) | 1 |
| `InternalActivityState` | 0 while running; 0x2 after `hlt` |

This is the architectural INIT/SIPI state (real mode, CS base = vector << 12). It is the same image as a created VP 1 has except for `CS`
and `RIP` (created: CS 0xf000 base 0xffff0000, RIP 0xfff0). **No register image has to be written for an AP that is started by SIPI.**

## 4. What a Multiboot AP needs

- The Multiboot specification (0.6.96) describes the machine state only for the processor that enters the kernel. As recalled, it does not
  describe application processors: the kernel finds them (MP tables or ACPI), copies a real-mode trampoline below 1 MiB and sends INIT and
  SIPI itself. **Unconfirmed:** the specification is not in the `primarysource` catalogue (`docs/hurd-plan.md` section 3.2 and R0), so
  this was not read here; the statement that it leaves the AP to the OS is from memory.
- Therefore the AP's image is the real-mode one in section 3, and the kernel's trampoline switches to protected mode. The Multiboot
  protected-mode flat image (`EAX` 0x2BADB002, flat CS/DS) applies to processor 0 only and must **not** be written to processor 1.
  A monitor that wanted to start an AP directly in protected mode could write registers and clear `StartupSuspend` (attempt 1 phase b);
  nothing says a Multiboot kernel expects it, and it would be a deviation from the hardware sequence.
- **Unconfirmed, and decisive for gnumach/Hurd:** how Mach discovers its processors. The Multiboot path builds no ACPI tables and no MP
  tables (`docs/multiboot-cli-real-run-2026-12-20.md`: "no ACPI tables, so no guest finds them"; a case-insensitive search for "acpi" and "madt" in
  `vm/multiboot_boot.rs` finds nothing). The Linux path builds a MADT with `cpus` local APICs (`hvworker-boot::acpi`). A Multiboot kernel
  cannot start an AP it cannot find; an MP floating pointer structure or a MADT in the BIOS area is the likely need and is not read
  from any source here.
- The local APIC of a Multiboot kernel on `--legacy-irq` is the emulated one; attempt 2 shows the memory-mapped ICR works from 32-bit
  protected mode with paging off. The x2APIC MSR route and the Hyper-V enlightened ICR MSR were not tried here (Linux used one of them
  and its AP started: `docs/smp-plan.md`).

## 5. The minimal sequence the monitor must implement

For a guest that starts its own APs (the normal case): **nothing**, with the monitor as it is. Each VP already has a thread inside
`run_once` (`vm/run_loop.rs`), VP 1's thread is simply blocked until the platform starts it, and exit handling is per VP. What is missing
is evidence (a kernel that does it) and, for a Multiboot guest, firmware tables so the kernel finds the AP.

If the INIT/SIPI trap is wanted (it is not needed; reasons for it: count, log, bound or veto guest-chosen start-ups):

1. Extended exits |= 0x40 before `WHvSetupPartition` (`vm.rs` `EXITS`).
2. Handle reason 0x1006 on the VP's own thread: ICR = `union_words[0]`; delivery mode = bits 10:8 (5 INIT, 6 start-up); vector = bits 7:0;
   destination = bits 63:56 in xAPIC mode (this layout is the architecture manual's, from memory, and matches the two values observed);
   resume with RIP unchanged (`instruction_length` is 0 and `rip` is already past the write).
3. For INIT then for SIPI: `WHvRequestInterrupt` with `Type` 5 / 6, `Destination` = the target APIC id, `Vector` = the SIPI vector (0 for INIT),
   edge, physical; refuse (count) a destination that is not a created VP, the broadcast shorthands and a vector whose page is outside guest RAM.
   Attempt 3 did INIT then SIPI in that order with no delay and both were accepted.
4. Nothing else is required; do not write registers and do not touch `InternalActivityState`.

For a monitor-initiated start (a "start AP at entry" mode, not what Mach expects): `WHvRequestInterrupt(Init)`, `WHvRequestInterrupt(Sipi,
vector)` from any thread (attempt 4), or write the registers and then `InternalActivityState` = 0.

## 6. Plan for a later agent, with file-level changes

Goal: a Multiboot kernel started with `--cpus 2` brings up processor 1 and processor 1 runs guest code. Order:

1. **Test kernel first, no product change** (`crates/hvworker/tests/multiboot_cli_real.rs`, `crates/hvworker/tests/stub_asm/mod.rs`): one more
   `#[ignore]` test, `multiboot_cli_kernel_brings_up_its_second_processor`. The stub copies a 16-bit trampoline to 0x8000 that writes a byte
   to COM1 or a sentinel word in RAM, writes ICR high 0x01000000 and ICR low 0x4500 and 0x4608 as in `hvworker-sys/tests/smp.rs`
   (`bsp_code`), waits (bounded) for the sentinel, prints `AP OK`, then the usual `END` and power-off. It passes `--cpus 2` and asserts serial
   `AP OK` and `exits per vp` with a non-zero second entry. The assembler needs `mov dword [abs32], imm32` (`C7 05`) and a real-mode
   trampoline blob, both small additions to `stub_asm/mod.rs`. Expected from this note: it works with no product change, since the monitor
   is unchanged. Run it with `-Filter second_processor`.
2. **Report per-VP facts** (`crates/hvworker-vm/src/vm/run_report.rs`, the CLI's report line): keep `exits per vp`; add the count of
   `Halt` exits per VP only if a test needs it. Not required by the sequence.
3. **If a kernel cannot find its AP** (gnumach): the Multiboot path needs tables. Options, owner's choice (not taken here): a MADT through the
   existing `hvworker-boot::acpi` builder placed in the BIOS area with an RSDP, or an Intel MP floating pointer. Files: `crates/hvworker-boot/src/multiboot.rs`
   (or its loader), `crates/hvworker-vm/src/vm/multiboot_boot.rs`, a new field in `multiboot_boot` config, `crates/hvworker/src/cli` for a flag. Which
   one Mach reads is unconfirmed (`docs/hurd-plan.md` section 7).
4. **Optional trap handling** (only if section 5's veto/count is wanted): `crates/hvworker-vm/src/vm.rs` (`EXITS` |= 1 << 6), `crates/hvworker-vm/src/vm/exits.rs`
   (a new `EXIT_APIC_INIT_SIPI_TRAP` arm that calls a new `Hypervisor::request_interrupt` method), `crates/hvworker-vm/src/vm/hypervisor.rs` (the trait method and the
   fake used by `monitor_tests.rs`), `crates/hvworker-sys/src/run.rs` (an exported constant 0x1006 and a typed ICR accessor on `ExitContext`; the decode
   already keeps `union_words[0]`), tests with a fake for: INIT then SIPI order, a bad destination, a vector outside RAM, a SIPI with no preceding INIT.
5. **Do not forget the cancel path**: `run_vps` cancels every VP on stop, and a VP that has never started is blocked in `run_once`; attempts 2 to 4 ended
   with `run returned canceled` on a halted or blocked VP, so the existing cancel path is sufficient. Attempt 1 phase a shows a cancelled blocked VP returns
   normally.
6. **Interrupt delivery to VP 1** is the other agent's work (the pit-delivery pass); an AP that sits in `hlt` needs interrupts to leave it.

Open: `hurd.smp` row in `ROADMAP.md` (not edited by this pass; another agent holds it).

## 7. What stays unverified

- Behaviour with x2APIC emulation mode (`WHvX64LocalApicEmulationModeX2Apic`), the INIT-only case (an INIT with no SIPI: the state
  afterwards was not read), a SIPI with no INIT, a second SIPI, an INIT to a running VP, a SIPI vector pointing into unmapped memory,
  the ICR broadcast shorthands, and APIC ids other than the VP index.
- Three or more processors; more than two threads were not run.
- That any Multiboot kernel (gnumach, Hurd) discovers or starts its AP this way.
- The delay the architecture asks between INIT and SIPI: not needed here (the two injected requests were about 24 ms apart in attempts 3 and 4
  by harness timing, and the guest stub of attempt 2 waited only a 0x1000-iteration loop).
