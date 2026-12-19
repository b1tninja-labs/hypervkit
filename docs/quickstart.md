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
2026-12-19 at 7567e11 and matches it (`info` was run earlier the same day, before the flags below were added).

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
| `--mem-mib <N>` | guest memory in MiB | 64 to 16384, default 256 |
| `--console` | attach the virtio console; its output is printed to stdout after the run | off |
| `--stdin-console` | push lines of stdin to the console; needs `--console` | off |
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
| `--probe <class-guid>[,<instance-guid>][:<name>]` | offer a silent VMBus channel of any device class; what the guest wrote is printed after the run (a `--- probe ---` section on stdout). GUIDs are 8-4-4-4-12 hex; the instance defaults to a fixed pattern, the name to `probeN` | repeatable, at most 4; name of letters, digits, `_`, `.` and `-`, at most 32 bytes; no two probes with the same instance or name |

`--initrd builtin-hvc-writer` writes `hello from hvworker` to the console and needs `--console`. `--initrd builtin-kvp-daemon` is the
hand-assembled daemon of experiment E1 (`docs/kvp-investigation.md` section 8): it registers with the guest's `hv_kvp` driver through
`/dev/vmbus/hv_kvp`, logs to `/dev/kmsg`, never answers a request and implies `--kvp`. The command line's own `--cmdline` replaces the
default and cannot be combined with `--cmdline-append` or `--console-of-record`. (The `--help` text says `--cmdline-append` is not
allowed with `--console-of-record`; `parse_run` and the test `console_of_record_preset` allow it, and this page follows the code.)
Repeating any `run` flag other than `--probe`, an unknown flag,
a missing or non-numeric value, or a value out of range is a usage error (`--probe` may repeat, up to 4 times). `--help` inside `run` must be the only argument.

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
and the guest's serial text on stdout, then the report on **standard error** (`RunReport::print`), then, on stdout, a `--- probe ---`
section with the probe records when any `--probe` was given and the guest wrote something (`probe_report_text`), and last the line
`guest powered off` on stdout when the run ended as `Ending::GuestPoweredOff`. Stdout and stderr are therefore
separate streams; redirect them separately.

`Ending` (`crates/hvworker-vm/src/vm.rs`) says how the run ended:

| Variant | Meaning | Exit |
|---|---|---|
| `Deadline` | the `--timeout-secs` deadline passed | 0 |
| `GuestPoweredOff` | the guest accepted the host's shutdown request and then powered off. Recognised from the ACPI PM1a sleep-control write (`SLP_EN` with the S5 type, `pm1a_powered_off`) or, as a fallback, from the console lines `reboot: System halted` / `reboot: Power down` | 0 |
| `Halt { rip }` | the guest executed `hlt` with interrupts it cannot take; `rip` is the instruction pointer | 0 |
| `Failed(String)` | the run call, or an answer to an exit, failed | 4 |
| `Unhandled(String)` | an exit the monitor does not handle; the exit is printed | 4 |

`RunReport` fields (all public; `print()` shows the first group on stderr as `ended: ...`, `exits per vp`, `channels`, `io ports`,
`hypercall codes`, then `vmbus:`, `hypercall:` and `pci:` lines and a `console:` line when a console is attached):

- Outcome and counts: `ending`; `exits` (sum of `vp_exits`); `vp_exits` (per vCPU); `wakeups` and `wake_counts` (servicing passes
  without an exit, by reason); `cancels`; `elapsed`.
- Guest activity: `port_counts` (I/O port accesses by port); `hypercall_counts`; `hypercall_log` (first hypercalls); `vmbus_log`
  (VMBus and integration-component events); `channels` (opened channels: `relid`, `stage`, `age`); `ic` (what the integration-component
  exchanges showed).
- Serial and console: `serial` (bytes; `serial_text()` for text); `console_output` (`console_text()`); `console_status`;
  `console_driver_ok`.
- PCI and interrupts: `msi_delivered`, `msi_dropped`, `pci_log`, `pci_devices` (per device: name, slot, final status, DRIVER_OK seen,
  queue notifications, MSI-X messages, counters), `balloon_inflated`, `net_frames`.
- `probe_log` and `probe_dropped`: what the `--probe` channels recorded (guest-chosen bytes, capped) and how many records the caps kept out.
- `pm1a_powered_off`: true when the ACPI sleep-control write was seen; false when the run ended by the console-text fallback or not at
  all. The report struct has further fields beyond line 252 of `vm.rs` that this page did not read **(not verified)**.

## Where logs go

- The CLI uses no logging crate and reads no `RUST_LOG`-style variable (a search for `env_logger`, `tracing` and `RUST_LOG` found
  nothing in `crates/`). Output is plain `println!`/`eprintln!`: serial text and console text on stdout, the report and errors on stderr.
- `scripts\run-guest-tests.ps1` writes its logs to `%TEMP%\hvworker-guest-logs-<timestamp>\` (one `.log` plus `.log.err` per test, and
  `build-<package>-<target>.log`), never into the repository, and prints the directory at the end.
- Write your own scratch output outside the repository too; `git add -A` commits it (`AGENTS.md`).

## Ignored partition tests

Tests that create a partition are marked `#[ignore]`, so `cargo test` and the gate skip them. They live in
`crates/hvworker-vm/tests/linux.rs` (11), `crates/hvworker-vm/tests/kvp_linux.rs` (2), `crates/hvworker-vm/tests/probe_linux.rs` (3) and
`crates/hvworker-sys/tests/*.rs` (15): 16 ignored tests in `hvworker-vm` and 15 in `hvworker-sys`, from `cargo test -p <crate> -- --ignored --list`
on 2026-12-19 at 7567e11. `scripts\run-guest-tests.ps1 -List` prints only 26 of them: the script scans `hvworker-vm/tests/linux.rs` and
`hvworker-sys/tests/*.rs` and **does not list or run the tests of `kvp_linux.rs` and `probe_linux.rs`**; those are run by hand with
`cargo test -p hvworker-vm --test kvp_linux -- --ignored` (or `--test probe_linux`). **Do not run any of them without the owner's word in chat in this session** (`AGENTS.md`).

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
  machine; its probe channel is polled by the monitor (`VmConfig::probe`).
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
  host, `VmConfig` and the event-driven `Vm` runner on 1 to 8 vCPUs.

## Doc index

Every file in `docs/`, one line each (from its first paragraph), plus the root documents:

- `docs/apic-id-notes.md`: research note on why CPU 1 landed in its own package (APIC id and topology); no partition was created for it.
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
- `docs/vmbus-observed.md`: VMBus as observed in Microsoft's binaries and on a live Linux guest; not catalogue-backed.
- `docs/vmbus-storage-plan.md`: design note for VMBus synthetic SCSI (storvsc) and network (netvsc) devices; nothing built.
- `docs/vsock-hyperward.md`: design note on reaching hyperward's guest agents through virtio-vsock.
- `docs/windows-guest-plan.md`: research note on what a UEFI, and eventually Windows, guest would need; mostly from memory.
- Root: `README.md` (status), `PLAN.md` (scope and owner decisions D1 onwards), `ROADMAP.md` (the obligation matrix),
  `CONTRIBUTING.md`, `AGENTS.md` (commands and invariants), `scripts/README.md`.

## What is not built

From the `[open]` rows of `ROADMAP.md` (revised 2026-12-19), plus the `[part]` rows that say a piece is a model only:

- `boot.linux`: a Linux guest booted to a shell on the console (the guest boots, but there is no shell or userland of ours).
- `dev.chipset.attach`: the chipset is attached only as an opt-in `VmConfig::chipset` (no CLI flag); the HPET cannot be discovered by the guest (no ACPI table layout in a source available here) and no interrupt delivery through the I/O APIC has been observed.
- `dev.vsock.attach`: virtio-vsock and `hvworker-guestlink` are not attached to a guest; no connection to a guest agent yet.
- `dev.vmbus-storage`: no VMBus synthetic storage (storvsc) channel.
- `dev.blk.file`: no file backend for virtio-block (an owner decision, because the guest controls the offsets).
- `ic.kvp-daemonless`, `ic.kvp.e1`: experiments E1 and E2 are done (the cause was a driver waiting for a daemon; a registering daemon gets the negotiation, and an unanswered enumerate is failed by the driver with `0x80004005`), but no real daemon has replied to an enumerate, get or set, so no KVP data has crossed.
- `vmbus.probe.attach`: the probe channel is attached and tested on a fake platform; what a real guest writes to a probe channel is not recorded here.
- `feas.coexist`: how WHP runs beside Hyper-V's own VMs is not recorded.
- Block and vsock device models, the chipset models and the guestlink relay are unit-tested only; no disk or network a guest can use;
  no Windows guest (a plan only); no UEFI.
- The `hvworker run` command has not been exercised on a guest from the binary (`AGENTS.md`).
