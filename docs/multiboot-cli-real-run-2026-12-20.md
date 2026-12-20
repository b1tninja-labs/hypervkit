# The `hvworker` binary booting a Multiboot kernel on a real partition, 2026-12-20

The owner approved (in chat, 2026-12-20) running the ignored partition tests without asking and widening the envelope as needed.
`docs/multiboot-real-run-2026-12-20.md` ran the library path (`Vm::boot_multiboot_with_config`). This run drives the **built
`hvworker` program** (`CARGO_BIN_EXE_hvworker`) through its command line: `--multiboot-kernel`, `--multiboot-module`,
`--multiboot-cmdline`, `--legacy-irq`, `--ide-disk` and `--cpus 2`.

## What ran

- Tree: a clean `git archive HEAD` copy (`0ce67e9`) with the new files overlaid (`crates/hvworker/tests/multiboot_cli_real.rs`,
  `crates/hvworker/tests/stub_asm/mod.rs`, `scripts/run-guest-tests.ps1`), a `CARGO_TARGET_DIR` outside the repository.
- Command: `powershell -File scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter multiboot_cli -TimeoutSeconds 150`.
  Log directory of the final run: `D:\temp\hvworker-guest-logs-20261220-120933`. All four ignored tests **passed**.
- The test starts the binary with stdout and stderr redirected to files, waits (at most 90 s, then kills only its own child) and
  reads both. Files it writes under the temp directory, removed at the end: the kernel, a 12-byte module (`hello module`) and a
  2048-byte disk image (4 sectors; sector n begins `HVWORKER-SEC<n>`, bytes 510 and 511 of sector 0 are `55 AA`, the rest a
  counting pattern). The kernel is assembled in the test (`stub_asm/mod.rs`, a local copy of the assembler of `common/mod.rs`,
  which was not edited); no binary file is in the repository.
- Envelope: 64 MiB, 1 vCPU (2 in one test), 20 s or 5 s guest timeout; no network, no existing VM, no image of anyone else's.
- The kernel (`cli_kernel`): checks EAX, builds its own GDT, prints `flags`, the command line, the module count, string and bytes,
  then (with the disk) issues `READ SECTORS` for LBA 0 and 1 and `IDENTIFY DEVICE` through the legacy ports, reading each 256-word
  sector with `rep insw`; (with ticks) builds an IDT gate for vector 0x20, remaps the 8259 pair to 0x20 and 0x28 with only IRQ 0
  unmasked, programs the PIT's channel 0 (mode 2, 11932, about 100 Hz), executes `sti` and loops on `hlt` until three interrupts
  have been counted, and prints the count; it ends with `END` and the sleep-control write.

## Exact results

### All flags, one vCPU (`multiboot_cli_kernel_with_module_cmdline_legacy_irq_and_ide_disk`)

Arguments: `run --multiboot-kernel <k> --multiboot-module <m>=mod one --multiboot-cmdline "root=/dev/hd0 --verbose" --legacy-irq
--ide-disk <img> --mem-mib 64 --timeout-secs 20 --verbose`. Exit code **0** after 0.1 s. Stdout:

    --- serial ---
    MB OK
    flags=0000024D
    cmd=root=/dev/hd0 --verbose
    mods=00000001
    mstr=mod one
    mdat=hello module
    sec0=HVWORKER-SEC0..
    sig0=0000AA55
    sec1=HVWORKER-SEC1...
    sig1=00001312
    idsec=00000004
    END

    guest powered off

Stderr (excerpt): `multiboot boot (64 MiB)`, `kernel: 0x00100000..0x001003ee (1006 bytes in memory, file 1006 bytes)`,
`modules: 1 (12 bytes)`, `module 0: 0x00101000..0x0010100c (12 bytes, string 7 bytes)`, `info block: 0x00102000..0x001020d9 (217
bytes), command line 23 bytes`, `gdt: 0x00007000`, `entry: eip 0x00100060 esp 0x04000000 eax 0x2badb002 ebx 0x00102000`,
`registers set on processor 0: 17`, `ended: guest powered off after 210 exits, 7.93ms`, `exits per vp: [210]`,
`io ports (port: count): {1f0: 768, 1f2: 3, 1f3: 3, 1f4: 3, 1f5: 3, 1f6: 3, 1f7: 6, 3f8: 185, 608: 1}`.

Reading: the CLI read the files and reached the library with the right values (flags `0x24D` = memory, command line, modules, memory
map, loader name; command line, module string and module bytes as given). The IDE disk answered `READ SECTORS` (sector 0 text and
the `55 AA` signature, sector 1 text and its last word `0x1312` = bytes 18 and 19 of the pattern) and `IDENTIFY` (word 60 and 61 =
4 sectors). `rep insw` on port 0x1F0 moved 3 x 256 words (768 port accesses, one per element) through the string port path; each of the
three commands wrote sector count, LBA low, mid, high and drive/head once (3 each) and 0x1F7 six times in all (a command write and a status
read per command); no other claim is made about the status polling.

### No legacy flags (`multiboot_cli_kernel_without_the_legacy_flags_boots_and_powers_off`)

`run --multiboot-kernel <k> --mem-mib 64 --timeout-secs 20`: exit 0, serial `MB OK`, `flags=00000245`, `cmd=`, `END`, then
`guest powered off`.

### Two vCPUs (`multiboot_cli_kernel_with_two_vcpus`)

`run --multiboot-kernel <k> --cpus 2 --mem-mib 64 --timeout-secs 20`: the CLI and the library **accept** `--cpus 2` with a Multiboot
kernel. Exit 0 after 0.1 s; serial `MB OK`, `flags=00000245`, `cmd=`, `END`; `guest powered off`. Stderr:
`registers set on processor 0: 17`, `ended: guest powered off after 31 exits, 1.31ms`, **`exits per vp: [31, 0]`**.
So processor 1 was created and run (a thread each) but produced **no exit at all**, and no register image or start-up
(no INIT or SIPI) was given to it. The kernel never tried to start it; what processor 1 executes, if anything, is not known from this run
(it raised no exit, no unhandled exit and no failure in the 1.31 ms the run lasted). A kernel that brings up its second processor
was not run.

### PIT interrupts (`multiboot_cli_pit_ticks_are_not_delivered_to_the_guest_observed_2026_12_20`)

`run --multiboot-kernel <k> --legacy-irq --mem-mib 64 --timeout-secs 5 --verbose`. The 8259 pair and PIT channel 0 were programmed
(`io ports`: `20: 1, 21: 4, 40: 2, 43: 1, a0: 1, a1: 4`, 39 exits), the guest executed `sti` and `hlt`, and **no interrupt arrived**:
exit 0 after 5.1 s, `ended: deadline after 39 exits, 5.01s`, `wakeups 0 (timer 0, poll 0, input 0, cancelled 0)`, serial ends
after `cmd=` (no `ticks=` line, no `END`). The test pins this observation (named with the date) and is expected to fail, and be
changed to expect `ticks=00000003`, when the cause is fixed.

Follow-up probes (library path in a scratch copy, 4 s deadline, `RunReport::diagnostics()`; not kept as tests):

| Guest wait loop | Local APIC SVR | Wakeups | `pit edges` | `pic deliveries` | Result |
|---|---|---|---|---|---|
| `hlt` | untouched | timer 0 | 0 | 0 | no tick |
| `pause` spin | untouched | timer 1 (once) | 1 (coalesced 15) | 1 (vector 0x20) | no tick reached the guest's handler (its `out 0x20` EOI never exited: port 0x20 count stayed 1) |
| `pause` spin, run again | untouched | timer 0 | 0 | 0 | no tick |
| `hlt` | written (0xFEE000F0 = 0x1FF) | timer 0 | 0 | 0 | no tick |
| `pause` spin | written | timer 0 | 0 | 0 | no tick |

The one run with a wake-up delivered a vector to the platform and the guest still did not run its handler; the same configuration
did not repeat it. **Cause not found.** Leads, none confirmed: the monitor's wait for the PIT deadline (`ChipsetHost::next_due`
through `Monitor::next_due`) does not fire reliably when the processor sits in `hlt` or in a loop with no exits;
the delivery uses `InterruptType::Fixed` through the emulated local APIC, which a guest that never enables its APIC (as a Multiboot
kernel on legacy interrupts normally does not) may not receive. The kernel in this test is the ordinary shape of such a guest, so
the second lead matters for any real Multiboot kernel on `--legacy-irq`.

### A usage error needs no partition

`ide_disk_without_legacy_irq_is_a_usage_error_before_any_partition` (not ignored, runs in the normal gate): `--ide-disk` without
`--legacy-irq` exits 2 with `--ide-disk needs --legacy-irq (its interrupt goes through the 8259)` and the disk path appears nowhere
in the output.

## Failures on the way (test stubs, not the program)

- The first `sig0` printed `0000AA00`: the stub loaded the word into EAX and then called `print_str` (which ends with AL = 0)
  before `print_hex`. Fixed in the stub.
- No other deviation: the program's exit codes, the boot summary and the serial text were as documented in `--help`.

## What stays unverified

- A kernel that is not a few hundred bytes of assembler (gnumach, Hurd): not run.
- Interrupts from the 8259, the IDE interrupt (IRQ 14, which the kernel here polls instead), the receive side of COM1
  (`com1_input` has no flag), the HPET and the I/O APIC (no ACPI tables, so no guest finds them).
- More than one processor actually executing guest code.
- `--ide-compat legacy` and write commands (the disk is read-only).

## Gates (clean `git archive` copy of 0ce67e9 plus the new files)

`cargo fmt --check` exit 0; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace --no-fail-fast`
2369 passed, 0 failed; `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace` clean; `cargo +1.85 check --workspace
--all-targets` clean.

## PIT ticks reach the guest: cause found and fixed (2026-12-20, later the same day)

The section "PIT interrupts" above ended with *cause not found* and two leads. Both leads were right, and a third cause
stood behind them. The pinned test `multiboot_cli_pit_ticks_are_not_delivered_to_the_guest_observed_2026_12_20` (history: it
asserted no `ticks=` line, `ended: deadline`, `wakeups 0`) was **replaced** by passing tests that expect `ticks=00000003`.
Tree: a clean `git archive` copy of `f44aa74` plus the changed files (listed below), a `CARGO_TARGET_DIR` outside the
repository; the partition runs used `scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter <x>` (64 MiB, one vCPU,
20 s guest timeout, no disk, no network).

### Facts from the SDK header (`WinHvPlatformDefs.h`, 10.0.26100.0, read in place)

- Registers: `WHvRegisterPendingInterruption` 0x80000000 (:312), `WHvRegisterInterruptState` 0x80000001 (:313),
  `WHvRegisterPendingEvent` 0x80000002 (:314), `WHvX64RegisterDeliverabilityNotifications` 0x80000004 (:316),
  `WHvRegisterInternalActivityState` 0x80000005 (:318).
- `WHV_X64_PENDING_INTERRUPTION_REGISTER` (:974-989): `InterruptionPending` bit 0, `InterruptionType` bits 1-3 (0 =
  `WHvX64PendingInterrupt`, 2 NMI, 3 exception; :3250-3255), `DeliverErrorCode`, `InstructionLength`, `InterruptionVector`
  bits 16-31, `ErrorCode` high half. `WHV_X64_INTERRUPT_STATE_REGISTER` (:960-970): `InterruptShadow` bit 0, `NmiMasked` bit 1.
- `WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER` (:1192-1208): `NmiNotification` bit 0, `InterruptNotification` bit 1,
  `InterruptPriority` bits 2-5, `Sint` in the high 16 bits. It is answered by `WHvRunVpExitReasonX64InterruptWindow` (0x7,
  :2815; context :3257-3260 names the `WHV_X64_PENDING_INTERRUPTION_TYPE` that became deliverable).
- `WHV_INTERNAL_ACTIVITY_REGISTER` (:1212-1223): `StartupSuspend` bit 0, `HaltSuspend` bit 1, `IdleSuspend` bit 2.
- `WHV_X64_PENDING_EXT_INT_EVENT` (:1021-1037, `WHvX64PendingEventExtInt` = 5, :996): an `ExtInt` pending **event** with an 8-bit
  vector exists too; **not tried** here (the pending interruption of type 0 worked).
- `WHV_INTERRUPT_TYPE` (:3442-3450) has Fixed 0, LowestPriority 1, Nmi 4, Init 5, Sipi 6, LocalInt1 9: **no ExtInt type for
  `WHvRequestInterrupt`**, so a request through that call always goes to the emulated local APIC. `WHV_X64_LOCAL_APIC_EMULATION_MODE`
  (:2704-2709) is None, XApic, X2Apic; the partition here uses XApic (value 1).
- The header says nothing about a halted processor and an injection. That part below is measured, not read.

### What was measured, in the order the causes were removed

Instrumentation: `eprintln!` in a scratch copy only (the wait loop, `service`, every `request_interrupt` and its result, the
registers read before an injection); the existing counters (`wakeups`, `io ports`) from `--verbose`.

1. **The monitor did not wake for the tick.** In the unmodified tree every `DBG wait` line showed a due time (`Some((19.8 ms,
   Timer))`) that moved forward by one period each time without a servicing pass: `wakeups 0`, 0 `service` lines in 5 s, 0
   `request_interrupt`. Cause: `Pit8254::next_deadline_ns` for modes 2 and 3 used `max(total_edges, edges_seen) + 1`, the
   first period boundary after the edges **elapsed**; the monitor's `recv_timeout` overshoots the boundary by a few
   milliseconds on Windows, the edge has then elapsed but not been polled, so the deadline jumps one period into the future
   and `wake_if_due` finds nothing due, for ever. (The one wake-up of the earlier `pause` probe was a run in which the wait
   did not overshoot.) Mode 0 had the same flaw (an unpolled elapsed edge gave `None`). Fix: count from `edges_seen`, so an
   unpolled edge is due at once (`hvworker-chipset/src/pit.rs`). Result alone: `wakeups 325 (timer 325)`.
2. **A fixed request to a disabled local APIC is dropped.** With the first fix only: 1 `request_interrupt` (Fixed, vector 32,
   edge, destination 0) returned `Ok(())`, the guest's handler never ran (`io ports` `20: 1`, no EOI), and the PIC kept IRQ 0
   in service, so no second request followed. A guest that never writes the APIC's spurious-vector register (a Multiboot
   kernel on the 8259) has its local APIC software-disabled, which drops a fixed interrupt silently. Fix: the 8259's vectors
   are no longer requested through the APIC; with `legacy_irq` they are queued (`ChipsetHost::with_extint_delivery`) and the
   monitor writes `WHvRegisterPendingInterruption` (type 0, the vector) into processor 0 (`hvworker-vm/src/vm/extint.rs`).
3. **An interruption written to a halted processor does not wake it.** With the second fix only, the registers read before
   the first injection were `RFLAGS` 0x212, `InterruptState` 0, `PendingInterruption` 0 and **`InternalActivityState` 2**
   (`HaltSuspend`); the write returned `Ok(())` and the handler still never ran (`io ports 20: 1`). Writing `InternalActivityState` with
   `HaltSuspend` cleared in the same call as the injection woke it: `ticks=00000003`, `io ports 20: 4` (the kernel's ICW1 and
   three EOIs), `exits per vp: [62]`, `wakeups 6 (timer 3, ..., cancelled 3)`, report line `chipset legacy extint: injected 3 deferred
   0 window exits 0 stops requested 3 dropped 0 failures 0 max queued 1`.

Also measured: the vCPU of a guest that executed `hlt` under the emulated APIC does **not** produce a `WHvRunVpExitReasonX64Halt`
exit (none in any run); `WHvCancelRunVirtualProcessor` returns it from `WHvRunVirtualProcessor` (a `Canceled` exit, counted as
`cancelled`), after which its registers can be read and written while its thread waits for the monitor's answer. That is the
mechanism: a servicing pass that finds a vector waiting cancels processor 0 (`stops requested`); the thread's `Cancelled`
request is answered by `Monitor::service_parked`, which reads `RFLAGS`, `InterruptState`, `PendingInterruption` and
`InternalActivityState`, and injects when `IF` is set, no interrupt shadow is active and nothing is pending.

**The interrupt window never came.** With `IF` clear (the kernel spins about 268 million iterations before `sti`) the vector
waits (`deferred 1`) and the `DeliverabilityNotifications` write (`InterruptNotification`) returned `Ok(())`, but in the runs
after `sti; pause` and after `sti; hlt` the report said `window exits 0`; before the periodic recheck existed the `sti; hlt` run
went to its 20 s deadline. What delivers in that case is the periodic cancel (`EXTINT_ARMED_RECHECK`, 10 ms while a window is
armed; `EXTINT_RETRY`, 5 ms while no window is armed): `injected 3 deferred 1 window exits 0 stops requested 4`. The window
request is kept because the header documents it and it costs one write; nothing relies on it. A tick that arrives while `IF` is
clear is therefore delivered up to 10 ms after `sti`. Not measured: an interrupt shadow (`sti` immediately before the
cancel), a guest that enables its local APIC (the fixed-request route is not used for the 8259 any more), more than one
processor, and the ExtInt pending-event route.

### What changed

- `crates/hvworker-chipset/src/pit.rs` (+ `pit/tests.rs`, 2 tests): `next_deadline_ns` counts from `edges_seen`.
- `crates/hvworker-sys/src/msr.rs`, `run.rs`, `lib.rs`: the register numbers and values above (`REG_PENDING_INTERRUPTION`,
  `REG_INTERRUPT_STATE`, `REG_DELIVERABILITY_NOTIFICATIONS`, `REG_INTERNAL_ACTIVITY_STATE`, `pending_external_interrupt`,
  `DELIVERABILITY_INTERRUPT_NOTIFICATION`, `INTERNAL_ACTIVITY_HALT_SUSPEND`) and `EXIT_INTERRUPT_WINDOW` (1 test).
- `crates/hvworker-vm/src/chipset_host.rs` (+ `chipset_host/tests.rs`, 5 tests): `with_extint_delivery`, the queue
  (`EXTINT_QUEUE_CAP` = 16, the host's choice, overflow counted), `ExtIntReport`.
- `crates/hvworker-vm/src/vm/extint.rs` (+ `extint/tests.rs`, 14 tests with a scripted hypervisor), `vm/exits.rs` (the
  interrupt-window exit and the call after every exit), `vm/schedule.rs` (`service_parked`, the retry in `next_due`),
  `vm/run_loop.rs` (the `Cancelled` request is answered parked), `vm/handle.rs` (`legacy_irq` turns the route on),
  `vm/monitor.rs` (one field), `vm.rs`, `lib.rs`, `report.rs` and `vm/run_report.rs` (the `chipset legacy extint:` line, only
  with the route on).
- `crates/hvworker/tests/multiboot_cli_real.rs`: the pinned test is gone; five ignored tests replace it (halted, running,
  interrupts off then `pause`, interrupts off then `hlt`; the kernel's wait is a `TickWait`), each expecting `ticks=00000003`, exit 0,
  no `ended: deadline`, and four writes to port 0x20.

Without `legacy_irq` nothing changes: `linux_golden.rs` and `linux_golden_cli.rs` pass untouched, the route is off by default
in `ChipsetHost`, and the new report line is printed only when it is on.

### Mutation checks (scratch copy, each reverted)

1. `pit.rs` back to counting from `total_edges()`: the two new pit tests fail (`a_period_end_that_passed_unpolled_is_due_now_not_one_period_later`,
   `a_mode_0_edge_that_passed_unpolled_is_due_now_and_gone_after_the_poll`) and the real halted test fails after 20.4 s.
2. `extint.rs` with the `HaltSuspend` clear disabled (`if false && ...`): `a_halted_processor_is_woken_by_clearing_halt_suspend_with_the_injection_and_other_bits_stay`
   fails and the real halted test fails after 20.3 s.
3. `handle.rs` without `.with_extint_delivery()` (the fixed-request route again): the real halted test fails after 20.3 s.

### Gates (clean `git archive` copy of `f44aa74` plus the 19 changed source files)

`cargo fmt --check` exit 0; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace --no-fail-fast`
exit 0, 156 `test result` lines, 2418 passed, 0 failed, 77 ignored; `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`
clean; `cargo +1.85 check --workspace --all-targets` clean. Partition runs on that tree: the eleven `multiboot` tests (four
`multiboot_real`, seven `multiboot_cli_real`), `the_host_kernel_boots_and_answers_the_integration_components` (60.1 s) and
`ioapic_and_hpet_are_seen_by_the_guest` (40.1 s) all passed.
