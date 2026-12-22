# Boot log notes

What the first watched boots showed (2026-12-19, WSL kernel 6.6.87.2, `--initrd builtin-sleeper`, 1 vCPU, 256 MiB, host CPU AMD Ryzen 9
9950X3D) and what was done about each guest-visible fault. The saved log of the first one is
`docs/demo/boot-20261219-135302.log` (git-ignored); the fixed runs were written outside the repository
(`boot-fix-4.log`, `boot-fix-5.log` in the session scratch directory). Each claim below says whether it was read, run or only
reasoned.

**Source status.** The `primarysource` catalogue had no AMD document loaded in the session that made these changes, so every
statement about what an AMD register *means* is **unconfirmed**: it comes from the Linux kernel's names for the registers
(`MSR_AMD64_OSVW_ID_LENGTH`, `MSR_AMD64_NB_CFG`, `MSR_K7_HWCR`) as remembered and from the guest's own log lines. The WHP side
(`WHvPartitionPropertyCodeMsrActionList`, `X64MsrExitBitmap`, `WHV_X64_MSR_ACCESS_CONTEXT`, `WHvRegisterPendingEvent`) was read
from the Windows SDK 10.0.26100.0 header `WinHvPlatformDefs.h` (`docs/sources.md`, S9) and its behaviour was observed on this
host (below).

## A. `unchecked MSR access error`: OSVW_ID_LENGTH and NB_CFG

**What the guest did.** `RDMSR from 0xc0010140` in `early_init_amd` / `cpu_has_amd_erratum`: the kernel asks for the
OS-visible-workaround length because CPUID tells it OSVW exists (the guest sees the host's CPUID leaf). `WRMSR to 0xc001001f` of
`0x0000400000000000` (bit 46) in `amd_bus_cpu_online`: the kernel enables extended configuration addressing through port 0xCF8.

**Cause.** WHP implements neither the OSVW registers nor a writable `0xC001001F`; the guest got `#GP`. Before this change the
monitor had no MSR exit at all (`ExtendedVmExits` held only the hypercall and SynIC exits, `crates/hvmkit-monitor/src/vm.rs`).

**Fix.** `crates/hvmkit-monitor/src/msr.rs` is the one table of MSRs the monitor answers; `crates/hvmkit-sys/src/msr.rs` is the
WHP side (action list, exit decoding, the `#GP` event).

| MSR | Name (kernel) | Read | Write | Reached through |
|---|---|---|---|---|
| `0xC0010140` | OSVW_ID_LENGTH | 0 (the kernel then uses its own family/model errata table) | not answered: `#GP` as before | the action list |
| `0xC001001F` | NB_CFG | a register the monitor holds, reset 0 | stored | the unhandled-MSR exit |
| `0xC0010015` | HWCR | a register the monitor holds, reset with bit 24 set (item B) | stored | the action list |

Everything else is **not** ignored. The partition is asked for an exit on every MSR the platform does not handle
(`X64MsrExitBitmap.UnhandledMsrs`, with `X64MsrExit` in `ExtendedVmExits`); the monitor answers the table and gives every other
access the `#GP(0)` a guest would have got (`WHvRegisterPendingEvent`, `Rip` unchanged). Each such fault is counted and the first
16 are named in the report (`msr faults ...`). Each table entry has a counter (`msr: NAME 0xINDEX rN wN`).

Observed on this host, 2026-12-19 (a scratch partition that set the properties and called `WHvSetupPartition`, no guest):

- `0xC001001F` in the action list makes `WHvSetupPartition` fail with `0xC0350006` for every action, and so does `0x10`; `0xC0010140`,
  `0xC0010015` and `0xC0010016` are accepted. That is why NB_CFG goes through the catch-all.
- `UnimplementedMsrAction = Exit` is refused (`E_INVALIDARG`); only the catch-all bitmap gives an exit.
- With the catch-all on, an unchecked `rdmsr 0xC001001F` that is *not* answered faults: before this change the platform answered
  that read (no error line) and faulted only the write. NB_CFG's read is therefore in the table, and **every other MSR read that
  the platform used to answer silently would now fault**. In the fixed runs three reads reached the fault path
  (`0xC0011029` twice, `0xC0010000`), all from kernel code that tolerates a fault (no guest message appeared). A future guest that
  does an unchecked read of such an MSR will see a `#GP` where it may have seen 0 before; the report names the MSR so the table can
  be extended on evidence. This is a decision for the owner: the table is the whole policy, and `crates/hvmkit-monitor/src/msr.rs`
  is where to change it.

**Tests.** `hvmkit-monitor` `msr::tests` (every table row and direction, the action list against the table, the fault log bound,
per-processor registers), `hvmkit-sys` `msr::tests` (entry encoding, exit decoding, the injected `#GP` bits).
**Real run.** `boot-fix-5.log`: no `unchecked MSR access error` line; report line
`msr: OSVW_ID_LENGTH 0xc0010140 r2 w0, NB_CFG 0xc001001f r1 w1, HWCR 0xc0010015 r1 w0`.

## B. `[Firmware Bug]: TSC doesn't count with P0 frequency!`

**Cause (from the kernel's behaviour; the source was not in the workspace).** `early_init_amd` reads `MSR_K7_HWCR`
(`0xC0010015`) and warns when bit 24 (TscFreqSel) is clear. The warning came straight after the OSVW read in the first log, in the
same function, and is gone after HWCR was answered with bit 24 set. The bit's name is **unconfirmed** against an AMD document.

**Fix.** HWCR is a per-processor register of the monitor with that bit set at reset (table row above). Nothing else depends on it: the guest has no P-states, takes
its TSC rate from `tsc_early_khz=3000000` and marks the TSC unstable on Hyper-V either way (item G). **Real run:** the line is gone.

## C. `PCI: Fatal: No config space access function found` / `PCI: System does not support PCI`

**Cause.** Linux decides that configuration mechanism 1 exists by writing `0x80000000` to port 0xCF8 and reading the same value back
(`pci_check_type1`), and with no DMI date it then needs a host bridge or a VGA controller on bus 0 (`pci_sanity_check`). With no
PCI device there was no PCI host in the monitor, so ports 0xCF8 to 0xCFF read all ones: no read-back, no mechanism. (With a PCI
device attached the host already carried a host bridge at slot 0 for exactly this reason, `pci_host.rs`.) The first log shows
ports `0xCF8` 95 times, `0xCFB` to `0xCFE` a few times.

**Fix.** With no PCI device, `crates/hvmkit-monitor/src/empty_pci.rs` answers those ports as an empty bus: the `hvmkit-pci`
`PciBus` with the same host bridge at slot 0 and nothing else (absent functions read all ones). It is not described in the ACPI tables and
owns no memory window, so the tables, the RAM limit (`0xFEC00000` without a PCI device) and every device-attached boot are
unchanged; with a device the real `PciHost` answers and the empty bus is not installed.
**Tests.** `empty_pci::tests` (read-back, class 0x0600 at 0xCFC and 0xCFE, every other slot absent, port range) and
`bus::tests::config_ports_are_all_ones_until_the_empty_bus_is_installed` (the failing case and the fixed case on the same bus).
**Real run:** `PCI: Using configuration type 1 for base access` and `... for extended access`; neither error line appears.

## D. The 3 s stall between `Loading iSCSI transport class` and `rdac: device handler registered`

**Observation (first log, 13:53 run).** Two gaps in the host-timestamped log: `iommu: DMA domain TLB invalidation policy` to `SCSI
subsystem initialized` took 2.12 s of host time while the guest's own clock advanced 0.001 s, and `Loading iSCSI transport class` to
`rdac: device handler registered` took 2.998 s of host time and 2.998 s of guest time. The first means the guest clock stood still
while real time passed (before the kernel switched clock source, its clock moves only on timer ticks); the second means the guest
spent the whole interval. Total: the guest reached `/init` at 9.2 s of host time but 5.4 s of guest time.

**What was checked.** The monitor's counters for that run: 43617 exits, 2 timer wake-ups, 0 poll wake-ups, 185 refused posts (the
benign occupied-slot retry) and none of the caps non-zero. The only host-side timers are the 10 ms outbox retry and the 50 ms reply
poll, neither of which can account for seconds. After the changes above, two runs of the same command line (`boot-fix-4.log`,
`boot-fix-5.log`) had **no** gap longer than 0.2 s between kernel lines once the guest clock was running (largest: 0.16 s), and the
iSCSI-to-rdac interval was 0.008 s. Both of those runs were made while many other builds were running on the same machine; the first
lines of each (before the kernel's clock starts, guest time 0.000) show host gaps of 0.3 to 0.8 s that are the monitor's console
output being slow under that load, not guest work.

**Conclusion.** Not reproduced after items A to C; the cause is **not determined**. The gap was not a monitor-side wait that the
counters show. The candidates that fit what was seen are host CPU contention (the vCPU thread not scheduled while other builds ran;
a starved vCPU sees real time pass, as in the second gap) and a guest wait that ended on a timer interrupt, which this monitor does
not delay. No code was changed for it. To settle it, run the same boot with and without the fixes under a quiet machine, or add a
per-interval exit-rate sample (not built).

## E. and F. The end-of-run report

`--follow` no longer prints the serial text a second time: `RunReport::summary` and `RunReport::verbose_summary`
(`crates/hvmkit-monitor/src/report.rs`) never contain it (the program prints it, or streamed it). The default report is the outcome,
exits per processor, wake-ups, the VMBus channel summary, the counters (port accesses, hypercalls, MSRs answered, the PM1a power-off
write), the `msr:` and `msr faults` lines when non-zero, and a `limits:` line when a cap or a refused post is non-zero; probe
records and PCI/chipset counters appear when those devices were configured. `--verbose` adds the per-port counts, the hypercall
codes and log, the VMBus log, the PCI log, the console line and the chipset detail: nothing was removed, it moved. `RunReport::diagnostics`
(what the ignored integration tests print) is unchanged and still includes the serial text.

## G. Benign lines in a boot with no userspace and no chipset

| Line | Meaning | Why it is expected |
|---|---|---|
| `reboot: Failed to start orderly shutdown: forcing the issue` | The Hyper-V shutdown service asked for a graceful shutdown and the kernel tried to run `/sbin/poweroff`. | `builtin-sleeper` has no userspace to run it; the kernel then powers off itself (`ACPI: PM: Preparing to enter system sleep state S5`, `reboot: Power down`), which the monitor recognises from the PM1a/sleep-control write. |
| `ACPI: No IOAPIC entries present` | The MADT lists no I/O APIC. | The chipset is opt-in (`VmConfig::chipset`, no CLI flag); the default VM has a local APIC only and SynIC/MSI interrupts. |
| `MTRRs disabled by BIOS` | CPUID reports MTRR support but the MTRR default-type register is not enabled. | There is no firmware; the guest runs with the PAT it programs itself (`x86/PAT: Configuration`). |
| `DMI not present or invalid.` | No SMBIOS tables. | The monitor builds none; the kernel carries on without them. |
| `i8042: PNP: No PS/2 controller found.` and `pnp: PnP ACPI: found 0 devices` | No keyboard controller and no ACPI-enumerated legacy devices. | The DSDT is a stub. |
| `tsc: Marking TSC unstable due to running on Hyper-V`, `tsc: Fast TSC calibration failed` | The kernel does not trust the TSC under a hypervisor and found no PIT/HPET/PM timer to calibrate against. | The guest uses `tsc_early_khz=3000000` from the command line and the Hyper-V reference-counter clock source (`hyperv_clocksource_msr`). |
| `Performance Events: PMU not available due to virtualization`, `NMI watchdog: Perf NMI watchdog permanently disabled` | No performance counters. | WHP does not expose them to this partition. |
| `rtc_cmos rtc_cmos: only 24-hr supported` | The CMOS stub reports a status byte without the 24-hour flag. | The stub is not a clock (the opt-in RTC of the chipset is). |
| `Unstable clock detected, switching default tracing clock to "global"` | Follows from the unstable TSC above. | |
| `msr faults ...: rdmsr 0xc0011029` etc. in the report | Reads of MSRs outside the table that the guest tolerates. | See item A; informational. |

## Unknown MSR policy option

`VmConfig::unknown_msr` (`crates/hvmkit-monitor/src/msr.rs`, `UnknownMsrPolicy`) chooses what the monitor does with an MSR access the
explicit table (`OSVW_ID_LENGTH`, `NB_CFG`, `HWCR`) does not answer. The table keeps precedence under both policies; only an
access outside it, or a direction the table leaves to the platform (a write to `OSVW_ID_LENGTH`), reaches the policy.

| Policy | Name for `UnknownMsrPolicy::parse` | An unknown `rdmsr` | An unknown `wrmsr` |
|---|---|---|---|
| `Fault` (default, the behaviour of every earlier version) | `fault` | `#GP(0)`, `Rip` stays on the instruction | `#GP(0)`, `Rip` stays |
| `ReadZeroWriteIgnore` | `read-zero-write-ignore` | 0 in `edx:eax`, `Rip` steps over the instruction | dropped, `Rip` steps over the instruction |

Both are counted per distinct (MSR, direction) with the same 64-key cap and an `other` counter. The report says which policy was in
force: faults print `msr faults (the guest got #GP; not in the table; policy <name>): N; by MSR: ...`, and under
`read-zero-write-ignore` an extra line `msr unknown reads answered 0 and writes ignored (policy read-zero-write-ignore; ...): N; by MSR:
...` is printed even when N is 0. The `Rip` step uses the same checked `next_rip` and the same 2 to 15 byte length validation as every
other MSR exit: an impossible length ends the run under either policy. A processor the VM does not have still gets the fault under both.

**Caveat.** Under `read-zero-write-ignore` a guest that probes an MSR sees "present and zero" and a write that "worked" instead of
`#GP`, which can change its feature detection and the code it then runs. It is an experiment option, not the default. The table and
the AMD register meanings above remain unconfirmed.
