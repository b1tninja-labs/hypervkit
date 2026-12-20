# Quickstart

For a developer who has just cloned the repository. Written 2026-12-19. Every statement below was read in the code or the docs named
beside it; anything not verified is marked **(not verified)**. `hvworker` is a research prototype (`README.md`), not a usable product.

## Prerequisites

- **Windows 11** (the development host is Windows 11 Pro; the code binds `WinHvPlatform.dll`, so nothing here runs on another OS).
- **The Windows Hypervisor Platform must already be enabled.** This repository never enables it and neither should you from here.
  To check, read-only:
  - `cargo run -p hvworker -- info` prints `Windows Hypervisor Platform: present`, `not present` or `unknown (...)`. It calls only
    `WHvGetCapability(HypervisorPresent)` (`crates/hvworker-sys/src/lib.rs`, `hypervisor_present`) and starts no partition.
  - Or, from an elevated PowerShell, `Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform` reads the optional feature's
    state. **(not verified: the feature name and the need for elevation are from general knowledge; no page in `docs/sources.md` states
    them, and `ROADMAP.md` row `feas.coexist` records that no page read gave the feature name.)**
- **Rust.** The minimum supported version is **1.85** (`rust-version` in `Cargo.toml`, mirrored in `clippy.toml`; `docs/msrv.md`;
  edition 2024). `rust-toolchain.toml` selects the `stable` channel with the `rustfmt` and `clippy` components, for development only; it
  does not set the MSRV. Install with `rustup`.
- **PowerShell 5.1** for the scripts (`scripts/README.md`: no modules, no network, no elevation).
- A WSL2 kernel is needed only to run a guest: `--kernel wsl` looks for `C:\Program Files\WSL\tools\kernel` and nothing else
  (`WSL_KERNEL_CANDIDATES` in `crates/hvworker/src/cli.rs`). It is read in place, never copied.

## Build

From the repository root:

    cargo build                 # the whole workspace (ten crates under crates/)
    cargo build -p hvworker     # just the program

Do not run `cargo fmt` or `cargo clippy --fix` from any other directory (`AGENTS.md`).

## The gates

`scripts\gate.ps1`, run from the repository root, runs four steps in order and stops at the first failure (`scripts/gate.ps1`):

1. `cargo fmt --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo test --workspace` (non-ignored tests only, so no partition is started)
4. `cargo doc --workspace --no-deps`, with `RUSTDOCFLAGS=-D warnings` set for that child process only

It prints the time per step and a summary. Exit codes: 0 all passed, 1 a step failed, 2 wrong directory (it refuses outside the
repository root, or if `git rev-parse --show-toplevel` disagrees with the workspace `Cargo.toml`). `scripts\gate.ps1 -Package hvworker-pci`
restricts every step with `-p`. These are the four commands `AGENTS.md` requires to pass before a change is done.

## The command line

    hvworker run --kernel <path|wsl> [OPTIONS]
    hvworker info
    hvworker --help

From a checkout: `cargo run -p hvworker -- --help`. The text below is `crates/hvworker/src/cli.rs`; `--help` was re-run on
2026-12-19 at 7567e11 and matches it (re-read, not re-run, at 29c1d00, where the change to `cli.rs` is the two refusals named under the flag table; `info` was run earlier the same day, before the flags below were added).

**`hvworker --help`** (also `-h` and `help`) prints the usage text and exits 0. **`hvworker info`** prints the version, whether the
Hypervisor Platform is present, and the ranges below, and exits 0. Neither starts a partition: `main.rs` dispatches `Help` and `Info`
before any `Vm` is built, and `info` makes one `WHvGetCapability` call. `info` takes no argument (`info -h` prints help).

**`hvworker run`** boots a guest, so **it starts a hypervisor partition**. Do not run it on the development host without the owner's
word in chat (`AGENTS.md`). The program's `run` path has not been exercised on a guest from the binary (`AGENTS.md`). Options:

| Flag | Meaning | Range / default |
|---|---|---|
| `--kernel <path\|wsl>` | bzImage to boot. **Required**, never implicit. | `wsl` = `C:\Program Files\WSL\tools\kernel` |
| `--initrd <path\|builtin-sleeper\|builtin-hvc-writer\|builtin-kvp-daemon>` | initial ramdisk | default none (an empty initrd) |
| `--cmdline <str>` | kernel command line | default is the one of `hvworker-vm/tests/linux.rs` (`DEFAULT_CMDLINE`) |
| `--cpus <N>` | virtual processors | 1 to 8, default 1 |
| `--mem-mib <N>` | guest memory in MiB | 64 to 16384, default 256; since f3c4f8d `Vm::boot_linux_with_config` refuses a size that would put RAM over the device windows (`VmError::RamOverlapsMmio`): above 3072 MiB (`0xC000_0000`) when a PCI device is configured, above 4076 MiB (`0xFEC0_0000`) otherwise. The argument parser itself still accepts up to 16384 **(not verified: that the program turns this into a boot error and exit code 3 was read from the code path, not run)** |
| `--console` | attach the virtio console; its output is printed to stdout after the run | off |
| `--stdin-console` | push lines of stdin to the console; needs `--console` | off |
| `--follow` | stream the serial output (and the console's, with `--console`) to stdout while the guest runs; see Watching a boot | off |
| `--timestamps` | prefix each followed line with `[seconds.millis]` since the run started; needs `--follow` | off |
| `--verbose` | print the long end-of-run report (per-port and hypercall counts, the VMBus, hypercall, PCI and chipset logs) instead of the short one; see Reading a run report | off |
| `--timeout-secs <N>` | stop the guest after N seconds | 1 to 86400, default 60 |
| `--cmdline-append <str>` | text appended, after a space, to the command line in force (the default, or the `--console-of-record` preset) | not with `--cmdline`; must not be blank |
| `--console-of-record hvc0` | use the preset command line that makes the virtio console the console of record (`docs/irq-clash-notes.md` section 7; `CMDLINE_HVC0_RECORD`) | needs `--console`; not with `--cmdline`; `hvc0` is the only preset |
| `--net` | put the virtio network device (an echo peer) on the PCI host | off |
| `--balloon` | put the virtio memory balloon on the PCI host | off |
| `--balloon-target-pages <N>` | balloon target in pages, set once the driver is up | 1 to the guest's page count (`mem-mib` x 256); needs `--balloon` |
| `--shutdown` | offer the shutdown integration channel | off |
| `--shutdown-after <N>` | send the shutdown request N seconds after the channel opened; implies `--shutdown` | 1 to `--timeout-secs` minus 1, so `--timeout-secs` must be at least 2 |
| `--kvp` | offer the data-exchange (KVP) integration channel | off |
| `--kvp-daemon-seconds <N>` | the built-in KVP daemon powers the guest off after N seconds | 1 to 50, default 12 (the initrd's own); needs `--initrd builtin-kvp-daemon` |
| `--probe <class-guid>[,<instance-guid>][:<name>]` | offer a silent VMBus channel of any device class; what the guest wrote is printed after the run (a `--- probe ---` section on stdout). GUIDs are 8-4-4-4-12 hex; the instance defaults to a fixed pattern, the name to `probeN` | repeatable, at most 4; name of letters, digits, `_`, `.` and `-`, at most 32 bytes; no two probes with the same instance or name; since 29c1d00 the instance may not equal that of a service the run offers (heartbeat `11..11` and time sync `22..22` always; shutdown `33..33` with `--shutdown` or `--shutdown-after`; KVP `44..44` with `--kvp` or the built-in daemon initrd) |

**`--probe` offers a silent channel only.** The storvsc and netvsc responders (`hvworker_vm::storvsc`, `hvworker_vm::netvsc`, which
answer the init handshake of the guest's SCSI and network drivers and, since f45322f, an absent SCSI target and the RNDIS control sequence; they give it no disk and no NIC) are **library-only**: they are
installed through `ProbeSpec` (`storvsc::probe_spec`, `netvsc::probe_spec`) in `VmConfig::probe`, and no `hvworker run` flag selects
one. Also since 29c1d00, `--kvp-daemon-seconds` plus 10 (`KVP_DAEMON_MARGIN_SECS`, for the guest to boot) must not exceed `--timeout-secs`.

`--initrd builtin-hvc-writer` writes `hello from hvworker` to the console and needs `--console`. `--initrd builtin-kvp-daemon` is the
hand-assembled daemon of experiment E1 (`docs/kvp-investigation.md` section 8): it registers with the guest's `hv_kvp` driver through
`/dev/vmbus/hv_kvp`, logs to `/dev/kmsg`, never answers a request and implies `--kvp`. The command line's own `--cmdline` replaces the
default and cannot be combined with `--cmdline-append` or `--console-of-record`. (The `--help` text says `--cmdline-append` is not
allowed with `--console-of-record`; `parse_run` and the test `console_of_record_preset` allow it, and this page follows the code.)
Repeating any `run` flag other than `--probe`, an unknown flag,
a missing or non-numeric value, or a value out of range is a usage error (`--probe` may repeat, up to 4 times). `--help` inside `run` must be the only argument.

**Unknown MSR policy.** `--unknown-msr <fault|read-zero-write-ignore>` (default `fault`) chooses what the monitor does with an MSR
access its table does not cover. `fault` injects `#GP(0)` and counts it, as every earlier version did. `read-zero-write-ignore`
makes `rdmsr` return 0 and ignores `wrmsr`, so a guest that probes an MSR by reading it sees "present, value zero" instead of
`#GP` and may take different code paths; it is an experiment option. The value is case-insensitive and `_` may stand for `-`; the
flag may be given once. It sets `VmConfig::unknown_msr` and has no interaction with the other flags.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | success: deadline reached or guest halted (`Ending::Deadline`, `Halt`, `GuestPoweredOff`); also `info` and `--help` |
| 2 | usage error: bad or missing argument, kernel or initrd file missing or unreadable (message on stderr) |
| 3 | boot error: the partition could not be built or started (`boot failed: ...` on stderr) |
| 4 | the run ended in `Ending::Failed` or `Ending::Unhandled` |

An example of the shape of a run (do not run it without the owner): `hvworker run --kernel wsl --initrd builtin-hvc-writer --console
--timeout-secs 30`.

## Reading a run report

After `Vm::run` returns, `main.rs` prints, in this order: the console output to stdout (only with `--console`), then `--- serial ---`
and the guest's serial text on stdout (with `--follow` one line saying how many bytes were streamed, not the text again), then the
report on **standard error**, and last the line `guest powered off` on stdout when the run ended as `Ending::GuestPoweredOff`.
Stdout and stderr are therefore separate streams; redirect them separately.

The report has two forms (`crates/hvworker-vm/src/report.rs`). **The default** (`RunReport::summary`) is about ten lines: `ended:`
(outcome, exits, elapsed), `exits per vp` with the wake-up counts, `channels:` (how many VMBus channels opened, and relid, stage
and age of each), `counters:` (port accesses, hypercalls, MSR accesses answered, whether the PM1a power-off write was seen), an
`msr:` line for each MSR table entry that was used and an `msr faults` line when the guest touched an MSR outside the table
(`docs/boot-log-notes.md` item A), a `limits:` line only when a cap or a refused post is non-zero, the `pci device` and `chipset:`
counter lines when those were configured, and the probe records and probe warnings when a `--probe` was given. A closing line says
what `--verbose` adds. **`--verbose`** (`RunReport::verbose_summary`) keeps all of that and adds the `io ports` and `hypercall codes`
tables, every `vmbus:` line (the hex dumps of the integration-component exchanges), the `hypercall:` log, the `pci:` log, the
`console:` line and the chipset detail. Neither form contains the serial text. `RunReport::print` and `diagnostics()` (used by the
ignored partition tests) still print everything, serial text included.

`Ending` (`crates/hvworker-vm/src/vm.rs`) says how the run ended:

| Variant | Meaning | Exit |
|---|---|---|
| `Deadline` | the `--timeout-secs` deadline passed | 0 |
| `GuestPoweredOff` | the guest accepted the host's shutdown request and then powered off. Recognised from the ACPI PM1a sleep-control write (`SLP_EN` with the S5 type, `pm1a_powered_off`) or, as a fallback, from the console lines `reboot: System halted` / `reboot: Power down` | 0 |
| `Halt { rip }` | the guest executed `hlt` with interrupts it cannot take; `rip` is the instruction pointer | 0 |
| `Failed(String)` | the run call, or an answer to an exit, failed | 4 |
| `Unhandled(String)` | an exit the monitor does not handle; the exit is printed | 4 |

`RunReport` fields (all public; `print()` shows the first group on stderr as `ended: ...`, `exits per vp`, `channels`, `io ports`,
`hypercall codes`, then `vmbus:`, `hypercall:` and `pci:` lines and a `console:` line when a console is attached; the program uses the two
forms above instead):

- Outcome and counts: `ending`; `exits` (sum of `vp_exits`); `vp_exits` (per vCPU); `wakeups` and `wake_counts` (servicing passes
  without an exit, by reason); `cancels`; `elapsed`.
- Guest activity: `port_counts` (I/O port accesses by port); `hypercall_counts`; `hypercall_log` (first hypercalls); `vmbus_log`
  (VMBus and integration-component events); `channels` (opened channels: `relid`, `stage`, `age`); `ic` (what the integration-component
  exchanges showed).
- Serial and console: `serial` (bytes; `serial_text()` for text); `console_output` (`console_text()`); `console_status`;
  `console_driver_ok`.
- PCI and interrupts: `msi_delivered`, `msi_dropped`, `pci_log`, `pci_devices` (per device: name, slot, final status, DRIVER_OK seen,
  queue notifications, MSI-X messages, counters), `balloon_inflated`, `net_frames`.
- `probe_log` and `probe_dropped`: what the `--probe` channels recorded (guest-chosen bytes, capped) and how many records were kept
  out, both by the run-wide caps and, since 29c1d00, by a probe's own caps.
- `probe_stats` (a `ProbeStats`, f3c4f8d; the counters of all probes added, zero without one): `packets_seen`, `bytes_seen`,
  `packets_overflowed`, `bytes_overflowed`, `events_overflowed`, `replies_sent`, `replies_dropped` (a reply the ring refused or
  that exceeded 16 per packet), `stalls`, and the memory counters of a probe responder: `memory_failures` (every refused
  `ProbeMemory` operation) with `memory_failure_reasons` (`too_large`, `out_of_range`, `unbacked`, `too_many_ops`, `poll_budget`),
  `replies_deferred` (a reply the guest's receive ring had no room for, kept and retried at a later poll), `backpressure_polls` (polls
  that read no packet because replies were waiting) and `budget_limited_polls` (polls that stopped reading because the per-poll
  budget of 1024 operations or 16 MiB could not cover another responder call). `probe_report_text` prints a `probe: memory
  operations refused ...` line after the records when any of the memory, drop, deferral or back-pressure counters is non-zero. A
  silent `--probe` leaves all of them at zero; they move only with a responder (library use).
- `chipset`: what the I/O APIC, HPET and RTC did, `None` unless `VmConfig::chipset` was set.
- `msr` (a `MsrReport`): per table entry of `hvworker_vm::msr::RULES` the reads and writes answered, `faulted` (accesses to an MSR
  outside the table, answered with `#GP`) and `faulted_first` (the first 16, MSR number and direction).
- Bounds and what they dropped (29c1d00, all counted, none silent): `vmbus_log_dropped` (VMBus and IC log lines past
  `MAX_VMBUS_LOG_LINES` = 2000), `post_refusals` (refused `WHvPostVirtualProcessorSynicMessage` calls, of which the first 8 are
  logged; status `0xC0350019` is the occupied-slot retry and benign, `docs/vmbus-observed.md`), `outbox_dropped` (host messages
  dropped because a vCPU's outbox already held `MAX_OUTBOX` = 256) and `serial_dropped` (serial bytes past the first 4 MiB).
  `RunReport::print` writes a `limits:` line (`diagnostics()`) only when one of them is non-zero. The IC channels read at most 64
  packets per pass and 4096 bytes per packet.
- `pm1a_powered_off`: true when the ACPI sleep-control write was seen; false when the run ended by the console-text fallback or not at
  all. The field list above was compared with `RunReport` at f3c4f8d; the exact text of every `print()` line was not re-read **(not verified)**.

## Where logs go

- The CLI uses no logging crate and reads no `RUST_LOG`-style variable (a search for `env_logger`, `tracing` and `RUST_LOG` found
  nothing in `crates/`). Output is plain `println!`/`eprintln!`: serial text and console text on stdout, the report and errors on stderr.
- `scripts\run-guest-tests.ps1` writes its logs to `%TEMP%\hvworker-guest-logs-<timestamp>\` (one `.log` plus `.log.err` per test, and
  `build-<package>-<target>.log`), never into the repository, and prints the directory at the end.
- Write your own scratch output outside the repository too; `git add -A` commits it (`AGENTS.md`).

## Ignored partition tests

Tests that create a partition are marked `#[ignore]`, so `cargo test` and the gate skip them. They live in
`crates/hvworker-vm/tests/linux.rs` (11), `crates/hvworker-vm/tests/kvp_linux.rs` (2), `crates/hvworker-vm/tests/probe_linux.rs` (3),
`crates/hvworker-vm/tests/storvsc_linux.rs` (2), `crates/hvworker-vm/tests/netvsc_linux.rs` (1) and
`crates/hvworker-sys/tests/*.rs` (15): 19 ignored tests in `hvworker-vm` and 15 in `hvworker-sys` (34), from `cargo test -p <crate> -- --ignored --list`
on 2026-12-19 at f3c4f8d. `scripts\run-guest-tests.ps1 -List` prints only 26 of them (11 + 15 from the script's file list; `-List` itself was last run at 7567e11): the script scans `hvworker-vm/tests/linux.rs` and
`hvworker-sys/tests/*.rs` and **does not list or run the tests of `kvp_linux.rs`, `probe_linux.rs`, `storvsc_linux.rs` and `netvsc_linux.rs`**; those are run by hand with
`cargo test -p hvworker-vm --test kvp_linux -- --ignored` (or `--test probe_linux`, `--test storvsc_linux`, `--test netvsc_linux`). **Do not run any of them without the owner's word in chat in this session** (`AGENTS.md`).

The approved envelope: **one partition at a time, at most 2 vCPUs, 256 MiB, 60 s, no disk, no network.** The limits live in the tests;
the script has no parameter for them.

`scripts\run-guest-tests.ps1` is the only supported way to run them as a batch:

    scripts\run-guest-tests.ps1 -List                                           # names only, runs nothing, needs no switch
    scripts\run-guest-tests.ps1 -List -Filter apic
    scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -Filter two_processors   # starts a partition: owner's word first
    scripts\run-guest-tests.ps1 -IKnowThisStartsPartitions -TimeoutSeconds 90

- **`-IKnowThisStartsPartitions` is mandatory** for any run; without it the script exits 2. `-List` is exempt because it only reads
  the sources.
- It builds each test binary (`cargo test --no-run`), then starts each test alone with `--ignored --exact <name> --nocapture`, and kills
  a test only if it outlives `-TimeoutSeconds` (default 150, range 10 to 600). A lock file `%TEMP%\hvworker-guest-tests.lock` stops a
  second instance (exit 3).
- It lists the process ids of `vmwp`, `vmmem`, `vmms` and `vmcompute` before, around and after the run and warns on a change; it stops
  nothing. A `vmmem`/`vmwp` change can be the test's own partition.
- Exit 0 if every test was `ok`, 1 otherwise. The run path of this script has not been exercised (`AGENTS.md`).

## Crate map

From `docs/layout.md` (dependencies point downwards; `unsafe` is allowed only in `hvworker-sys`):

- `hvworker`: the command-line program: `info`, `help`, `run` (argument parsing in `cli`, pure).
- `hvworker-hv`: documented Hyper-V constants (CPUID, MSRs, SynIC pages, hypercall codes), the integration-component packet codec (with
  KVP and shutdown codecs) and the topology CPUID overrides.
- `hvworker-vmbus`: VMBus channel messages, the SynIC message wrapper, ring buffers over page memory, the host-side negotiation state
  machine (since 29c1d00 an OPEN for an unoffered relid or without a usable ring GPADL is answered `OPEN_REFUSED`); its probe channel is
  polled by the monitor (`VmConfig::probe`).
- `hvworker-boot`: bzImage setup header, ACPI tables (RSDP, XSDT, FADT, MADT, DSDT with `Device(VMBS)`, optional PCI host bridge and
  MCFG) and the 64-bit boot layout.
- `hvworker-pci`: pure PCI function-bus model (configuration mechanism 1, ECAM, type 0 headers, BARs, capabilities, MSI-X).
- `hvworker-virtio`: virtio-mmio window, split virtqueues, entropy, console, balloon, net, block and vsock device models, and the
  virtio-pci modern transport.
- `hvworker-chipset`: pure models of an I/O APIC, an HPET, an RTC with CMOS RAM and a dual 8259 PIC; the I/O APIC, HPET and RTC are an opt-in `VmConfig::chipset` of the monitor (no CLI flag), the PIC is not attached.
- `hvworker-guestlink`: a bounded loopback relay between virtio-vsock connections and local TCP clients; binds `127.0.0.1` only, no
  access control.
- `hvworker-sys`: the WHP bindings (partition, VPs, run loop and exits, SynIC, interrupts, topology CPUID, XSAVE, dirty pages); the only
  crate with `unsafe`.
- `hvworker-vm`: the monitor: port-I/O device models, hypercall decoder, integration-component channels, clock, initramfs builders, PCI
  host, `VmConfig` and the event-driven `Vm` runner on 1 to 8 vCPUs; the library-only probe responders `storvsc` (init handshake, and an
  absent SCSI target) and `netvsc` (NVSP init and the RNDIS control sequence).

## Doc index

Every file in `docs/`, one line each (from its first paragraph), plus the root documents:

- `docs/apic-id-notes.md`: research note on why CPU 1 landed in its own package (APIC id and topology); no partition was created for it.
- `docs/boot-log-notes.md`: what the first watched boots showed: the MSR, P0-frequency and PCI faults fixed, the unexplained stall, and the benign lines.
- `docs/irq-clash-notes.md`: research note on the `genirq: Flags mismatch irq 4` message with three virtio-pci devices.
- `docs/kvp-investigation.md`: why the Linux guest never reads the KVP negotiation request (investigation of 2026-12-19; claims tagged), with the outcome of experiments E1 and E2 in section 8.
- `docs/layout.md`: how the workspace is organised and the crate map with test counts.
- `docs/linux-guest-plan.md`: plan for a Linux guest (P3 to P5), starting from the WSL2 kernel already on the host.
- `docs/msrv.md`: the minimum supported Rust version policy (1.85).
- `docs/plan.md`: where hvworker sits in the portfolio (untiered, unsequenced, no remote).
- `docs/quickstart.md`: this page.
- `docs/smp-plan.md`: plan, later run, for the Linux guest on two or more virtual processors.
- `docs/sources.md`: what was read, how, and what it supports; a fact enters `ROADMAP.md` only with a source here.
- `docs/virtio-transport-plan.md`: research note comparing three ways to attach `hvworker-virtio` devices to the Linux guest.
- `docs/vmbus-observed.md`: VMBus as observed in Microsoft's binaries and on a live Linux guest (including the probe observation of the SCSI and network classes and what the `post to vp 0 failed: HResult(-1070268391)` lines are); not catalogue-backed.
- `docs/vmbus-storage-plan.md`: design note for VMBus synthetic SCSI (storvsc) and network (netvsc) devices, with the observed probe packets and the results of stages 1 and 2 of each (storvsc: init handshake and an absent-target scan of 16 targets answered, no disk; netvsc: init and RNDIS control sequence answered and 52 data packets completed, no NIC claimed).
- `docs/storvsc-from-kernel-image.md`: the storage channel's wire layouts, read in memory from the WSL2 kernel image's type information and code (sections 1 to 9), and what a host must answer for the first EXECUTE_SRB and the SCSI scan (section 10).
- `docs/netvsc-from-kernel-image.md`: the same for the network channel (NVSP messages, handshake order, the RNDIS layer, timeouts).
- `docs/vsock-hyperward.md`: design note on reaching hyperward's guest agents through virtio-vsock.
- `docs/windows-guest-plan.md`: research note on what a UEFI, and eventually Windows, guest would need; mostly from memory.
- `docs/windows-vmbus-needs.md`: research note (b770633) on what a Windows guest would need from hvworker (hypervisor interface, platform, VMBus devices) and how much of it is sourced: the `primarysource` catalogue as served here has no TLFS or VMBus pages, so most items are tagged unconfirmed; nothing was run for it.
- Root: `README.md` (status), `PLAN.md` (scope and owner decisions D1 onwards), `ROADMAP.md` (the obligation matrix),
  `CONTRIBUTING.md`, `AGENTS.md` (commands and invariants), `scripts/README.md`.

## What is not built

From the `[open]` rows of `ROADMAP.md` (revised 2026-12-19), plus the `[part]` rows that say a piece is a model only:

- `boot.linux`: a Linux guest booted to a shell on the console (the guest boots, but there is no shell or userland of ours).
- `dev.chipset.attach`: the chipset is attached only as an opt-in `VmConfig::chipset` (no CLI flag); the HPET cannot be discovered by the guest (no ACPI table layout in a source available here) and no interrupt delivery through the I/O APIC has been observed.
- `dev.vsock.attach`: virtio-vsock and `hvworker-guestlink` are not attached to a guest; no connection to a guest agent yet.
- `dev.storvsc`, `dev.netvsc`: stages 1 and 2 of each are built and observed (`vmbus.storvsc.stage1`, `vmbus.storvsc.stage2`, `vmbus.netvsc.stage1`, `vmbus.netvsc.stage2`): the guest completes the storvsc init handshake and registers `scsi host0`; with the absent-target answers it scanned all 16 targets (an INQUIRY and a REPORT LUNS each, 32 commands, all answered) and printed no device line, so there is no disk and no LUN (that each target was found absent is inferred); the guest's NVSP init, buffers and RNDIS probe sequence are answered and accepted and, with the interface opened, it sent 52 data packets that were completed: an interface it could send on, not a NIC (nothing was received by the guest, the frames were not read). Both responders are library-only.
- `dev.blk.file`: no file backend for virtio-block (an owner decision, because the guest controls the offsets).
- `ic.kvp-daemonless`, `ic.kvp.e1`: experiments E1 and E2 are done (the cause was a driver waiting for a daemon; a registering daemon gets the negotiation, and an unanswered enumerate is failed by the driver with `0x80004005`), but no real daemon has replied to an enumerate, get or set, so no KVP data has crossed.
- `vmbus.probe.attach`: the probe channel is attached, and on 2026-12-19 a real guest's first packets on the SCSI and network classes were recorded (`docs/vmbus-observed.md`); a probe the guest does not answer ends its driver's probe (storvsc, -110) or leaves it waiting (netvsc).
- `feas.coexist`: how WHP runs beside Hyper-V's own VMs is not recorded.
- Block and vsock device models, the chipset models and the guestlink relay are unit-tested only; no disk or network a guest can use;
  no Windows guest (a plan only); no UEFI.
- The `hvworker run` command has not been exercised on a guest from the binary (`AGENTS.md`).

## Watching a boot

Without `--follow`, the serial text is printed only after the run ends. With it you watch the guest boot as it happens. **This
starts a hypervisor partition: do not run it on the development host without the owner's word in chat.**

    hvworker run --kernel wsl --follow --timestamps --mem-mib 256 --cpus 1 --timeout-secs 60 --shutdown-after 30

- `--follow` streams the guest's serial port (and, with `--console`, the virtio console, each of its lines prefixed `hvc0: `) to
  stdout, flushed as the monitor sees it. The monitor looks once per pass of its loop and once more when the processors have stopped,
  so a line appears as soon as the exit that wrote it has been answered.
- `--timestamps` (needs `--follow`) starts each line with `[  1.234] `: seconds since the run started, from the host's monotonic clock.
- **Sanitised.** The guest's bytes are untrusted. Only printable ASCII, newline, carriage return and tab are shown; every other byte
  (ESC, the other control characters, DEL, anything from `0x80` up) is shown as `.`, so a guest cannot send your terminal an escape
  sequence. The report's copy of the bytes is not altered.
- **No second copy.** With `--follow` the post-run `--- serial ---` section prints one line (`streamed above with --follow: N bytes`)
  instead of the text again, and the console output is not printed again either; the report on stderr never contains the serial
  text in either form (it used to, under `----- serial output (N bytes) -----`). The caps are unchanged: the serial buffer still keeps its first 4 MiB and counts the rest in `serial bytes dropped`. Bytes
  past the cap are not streamed; a single `[hvworker: ...]` line says so when that first happens.
- `scripts\demo-boot.ps1 -IUnderstand` builds the release binary if needed, runs the command above and tees everything to
  `docs\demo\boot-<yyyyMMdd-HHmmss>.log` (git-ignored), then prints the kernel version line, how the run ended and the exit code.
  Without `-IUnderstand` it refuses and starts nothing. The script has not been run on a guest as of 2026-12-19 **(not verified)**.

## Showing the guest's screen (framebuffer snapshot)

    hvworker run --kernel wsl --initrd builtin-sleeper --follow --timeout-secs 45 --shutdown-after 25 --framebuffer 1024x768 --fb-snapshot C:\temp\fb\boot.ppm

**This starts a hypervisor partition: do not run it on the development host without the owner's word in chat.**
`docs/graphics-plan.md`, "Milestone 1 result", has the numbers.

- `--framebuffer WxH` reserves a 32-bits-per-pixel linear framebuffer in the top of guest RAM (width 64 to 1920, height 64 to 1200;
  1024x768 is 3 MiB) and tells the guest kernel about it through `screen_info`; the kernel's `efifb` binds it. The guest cannot
  change the mode.
- The default and `--console-of-record` command lines get `console=tty0` in front of their first `console=`, so the kernel draws its
  log on the framebuffer and the serial port stays the console of record. An explicit `--cmdline` is not changed: add
  `console=tty0` before your last `console=` yourself.
- `--fb-snapshot <path.ppm>` writes the framebuffer as a binary PPM (P6) when the run ends, however it ended, and prints how many
  pixels are not black. The path must end in `.ppm`, must not be a directory and its directory must exist; a file there is replaced.
- `--fb-every-secs N` also writes `<name>-1.ppm`, `<name>-2.ppm` ... in the same directory every N seconds, at most seven (so
  `--timeout-secs / N` must be 7 or less), plus the final file: never more than eight files. The run is made in slices of N seconds;
  the report's elapsed time is then the last slice's.
- View a PPM with any viewer that reads P6, or `python -c "from PIL import Image; Image.open('boot.ppm').save('boot.png')"`.
- The pixels are the guest's output and untrusted: they can show anything. A snapshot made while the guest draws can be torn.
- **Lines that look like errors and are not.** An orderly-shutdown failure at power-off with no userspace, `ACPI: No IOAPIC entries
  present` (the chipset is opt-in), `MTRRs disabled by BIOS`, `DMI not present or invalid`, `No PS/2 controller found` and the
  `tsc: Marking TSC unstable` pair are expected in this VM; `docs/boot-log-notes.md` item G says what each means. The guest-visible
  faults of the first watched boot (two unchecked MSR accesses, the P0 frequency warning and the PCI configuration-space errors)
  are fixed there, items A to C, and the 3 s stall between the iSCSI and rdac lines (item D) was not reproduced.

## A virtio-gpu and an in-process network (2026-12-19)

Three flags put the newer device models on a guest. Each is a PCI device, so guest memory stays below 3072 MiB with it (`--mem-mib`
above that is refused at parse time with the limit named, the same `ram_limit` the monitor uses).

- `--gpu WxH` adds a virtio-gpu (2D, one scanout) with that preferred display size, 64x64 up to 1920x1200 (anything else, or anything
  that is not two decimal numbers around `x`, is a usage error, exit 2). The guest needs a virtio-gpu driver to use it; the WSL kernel
  has none (see below), so with it you get the PCI function and nothing drawn.
- `--net-switch` puts the virtio network device on an in-process Ethernet switch instead of the echo peer. It adds the device itself
  and is refused together with `--net` (they are two backends of one device). `--net-peer <ipv4>` attaches an ARP, ICMP echo and DHCP
  peer to the switch (address 1 to 223 in the first octet, 1 to 254 in the last; MAC `02:00:00:00:00:02`); it needs `--net-switch`.
  Without `--net-dhcp` the peer serves four addresses from `.15` of its /24 (`10.0.2.2` serves `10.0.2.15` to `.18`);
  `--net-dhcp <first>:<size>` picks another pool (size 1 to 16) and `--net-dhcp off` serves none. A peer inside its own pool is refused.
- The switch needs no thread: the monitor calls a hook (`hvworker_vm::NetPump`) once per servicing pass and once per memory exit, and
  while a hook is installed it wakes at least every 50 ms. The hook gets milliseconds and passes seconds to the switch (its ageing is
  300 ticks, so milliseconds would age a MAC out after 300 ms).

What the run report adds: `pci device gpu ...` lists only the non-zero counters (`--verbose`: all of them); `net pump: N calls` when
a hook ran; and, only when something crossed the switch, `net switch: frames in .. out ..` and `net peer: frames .. replies ..` lines
(`--verbose` always prints them, with every counter and the lease table).

`--fb-snapshot` now also works with `--gpu` (it needs `--framebuffer` or `--gpu`). One rule picks the frame: the GPU scanout if the guest
has flushed it since the device's last reset, else the boot framebuffer (`--framebuffer`), else nothing ("no framebuffer to snapshot").
The message after the write says which one it was (`gpu scanout` or `boot framebuffer`).

What a real guest showed (2026-12-19, WSL kernel, `--initrd builtin-sleeper`, 1 vCPU, 256 MiB, 25 s each; see the end of
`docs/graphics-plan.md` and `docs/ethernet-nic-plan.md` section 14 for the lines): `--gpu` shows the function in the guest's PCI
enumeration (`pci 0000:00:03.0: [1af4:1050]`) and the generic `virtio-pci` driver enabling it, no more; `--net-switch --net-peer`
shows `[1af4:1041]` and the net function at DRIVER_OK, but the sleeper initrd sends nothing, so no frame crossed the switch and the
peer was not exercised on a guest.


## Build configuration

- **MSRV.** The workspace declares `rust-version = "1.85"` and CI has an `msrv` job that runs `cargo +1.85 check --workspace --all-targets` (and the
  same for `crates/hvworker-viewer`); the `+1.85` matters because `rust-toolchain.toml` pins `stable`. Clippy runs on stable only, since 1.85 clippy
  fails on lints newer than it. CI has never run on GitHub (unproven); `.github/workflows/ci.yml` says so (`docs/msrv.md`).
  The code therefore uses no `let` chains (`if a && let Some(x) = ..`, stable only from a later release) and no library item
  newer than 1.85 (`cast_unsigned` and `cast_signed`, for one, are 1.87): nest the `if let` instead.
- **No Cargo features.** No crate here has a `[features]` table, so the default build is the only build; there is no
  "minimal" or "full" variant to test separately.
- **Windows.** CI runs on Windows because the crates link `WinHvPlatform` and `kernel32` (`hvworker-sys`); a build on another
  platform does not link. Building and the unit and integration tests need no hypervisor; only the `#[ignore]` partition
  tests do (`scripts/README.md`).
- **Devices.** The serial port is always present. Every other device is a switch on the command line and **off by default**:
  `--console` (virtio console), `--net` (echo peer) or `--net-switch` (with `--net-peer`, `--net-dhcp`), `--balloon`, `--gpu WxH`
  and `--framebuffer WxH` (efifb, with `--fb-snapshot` and `--fb-every-secs`). The PCI devices take slots 3, 4, 5, 6 in the order
  console, net, balloon, gpu, whichever subset is on; with none of them the guest sees an empty PCI bus with only the host bridge.
- **The combination matrix** is `crates/hvworker/tests/device_combinations.rs`: it parses every subset of nine switches (512
  command lines) with the real argument parser. 168 are accepted and 344 refused, the refusals being `--net` with `--net-switch`,
  `--net-peer` without `--net-switch`, `--fb-snapshot` without `--framebuffer` or `--gpu`, and `--stdin-console` without
  `--console`. Each accepted combination is laid out at its largest `--mem-mib` (3072 with a PCI device, 4076 without) with no
  partition: unique and stable slots, BARs inside the 64-bit window and disjoint, MSI-X table and PBA inside the BAR with one
  vector per queue plus one, guest RAM below the lowest device window and clear of the framebuffer reservation. A separate test
  checks that `--help` has an entry for every flag the parser accepts.