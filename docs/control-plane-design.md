# Design note: a control plane for hvworker, and how hyperward could use it

Written 2026-12-19. A design note answering one owner question: how should `hvworker` be integrated with `hyperward` (a) as an
optional backend behind hyperward's backend interface, (b) as an optional feature inside hyperward's WPF GUI, or (c) as a
vmconnect-style split (one worker process per VM, a local control pipe, a supervisor, the GUI and CLI as clients)?

Nothing here was run: no partition, no VM, no build, no test, no download, no script, and no file other than this one was
changed or committed. Code was read on 2026-12-19. Nothing in either repository implements any of this.

## 0. How to read the claims

| Tag | Meaning |
|---|---|
| `[hw: path]` | read in this repository (`D:\code\hvworker`, working tree at HEAD 361179e plus other agents' uncommitted edits) |
| `[hyp: path]` | read in the hyperward worktree `D:\code\hyperward\.claude\worktrees\heuristic-haslett-c93199` (branch `claude/guest-service-ghidra-bbc101`), paths relative to it |
| **unconfirmed** | inferred or from general knowledge; no source or code read here. Collected in section 11 |

Figures such as counts and caps are quoted from `AGENTS.md` and `docs/layout.md` of this repository as they stand on the
date above. This note proposes no new numeric cap as an observed value; where a new bound is needed it says "a new cap (owner
decides; needs a `RunReport` or equivalent counter per `AGENTS.md`)".

## 1. What exists today

### 1.1 hvworker

- One process, one partition, one run. `crates/hvworker/src/main.rs` `run()` reads the kernel and initrd, builds a `VmConfig`,
  calls `Vm::boot_linux_with_config(...)`, optionally spawns a stdin thread that calls `ConsoleInput::push`, then calls
  `vm.run(Duration::from_secs(options.timeout_secs))` and prints the `RunReport` afterwards `[hw: crates/hvworker/src/main.rs:50-135]`.
- `Vm::run(&mut self, deadline: Duration) -> RunReport` blocks; one host thread per vCPU, this thread services exits
  `[hw: crates/hvworker-vm/src/vm.rs:2200-2206]`. It returns only on `Ending::{Deadline, GuestPoweredOff, Halt, Failed,
  Unhandled}` `[hw: vm.rs:177-194]`. The deadline is `--timeout-secs`, 1 to `MAX_TIMEOUT_SECS` `[hw: cli.rs:34]`.
- Cross-thread handles that already exist while `run` is blocking `[hw: vm.rs:800-862]`: `ShutdownControl::request()`
  (queues one shutdown request on the shutdown IC channel; no effect unless `VmConfig::shutdown`), `ConsoleInput::push(&[u8])`
  (no effect without the virtio console), `BalloonControl::set_target_pages(u32)` (no effect without the balloon).
- Everything the host learns is in `RunReport` `[hw: vm.rs:251-328]`: `ending`, `exits`, `vp_exits`, `wake_counts`, `elapsed`,
  `serial` (first `Uart16550::MAX_OUTPUT` = 4 MiB) with `serial_dropped`, `console_output`, `vmbus_log` (2000 lines) with
  `vmbus_log_dropped`, `post_refusals`, `outbox_dropped`, `channels`, `ic` (`IcResults`), `pm1a_powered_off`, `net_frames`,
  `probe_log`, `probe_stats`, `balloon_inflated`, and so on. It exists only after `run` returns.
- CLI surface `[hw: crates/hvworker/src/cli.rs:246-300]`: `hvworker info | help | run --kernel <path|wsl> [--initrd ...]
  [--cmdline|--cmdline-append|--console-of-record hvc0] [--cpus N] [--mem-mib N] [--console] [--stdin-console] [--timeout-secs N]
  [--net] [--balloon] [--balloon-target-pages N] [--shutdown] [--shutdown-after N] [--kvp] [--kvp-daemon-seconds N]
  [--probe class[,instance][:name]]`. Exit codes are documented at the top of `cli.rs`; `exit_code(&Ending)` maps an ending.
- KVP: the host has an IC codec and a `KvpStore` (`hvworker-hv`); the built-in daemon initrd (`--initrd builtin-kvp-daemon`)
  is what answers the guest side. `docs/kvp-investigation.md` records why a stock guest never reads the negotiation. Whether a
  live host-side query of the store during a run is exposed anywhere: **unconfirmed** (not seen in `vm.rs`).
- Approved test envelope (`AGENTS.md`): one partition at a time, at most 2 vCPUs, 256 MiB, 60 s, no disk or network, and only
  with the owner's word in chat.

### 1.2 hyperward

- **Backend interface.** `IHyperVBackend` `[hyp: src/HyperWard.Core/IHyperVBackend.cs:8]` has VM ids as `Guid`, and methods for
  `ListVms`, `SetPower(Guid, PowerAction)`, checkpoints (4), `CreateVm`, `GetVmSettings`, `ModifyVm`, `DeleteVm`,
  host settings (2), `CreateVhd`, disks (3), DVD drives (6), export/import (4), switches (3), NICs (4), `GetThumbnail`,
  `GetGuestInfo`, `CopyFileToGuest`, and the console input family (`GetScreenResolution`, `TypeText`, `PressKeys`,
  `PressCtrlAltDel`, `TypeScancodes`, `MoveMouse`, `ClickMouse`, `ScrollMouse`). The doc comment says a backend does no policy
  checking; callers (C ABI and broker) check first. Implementations: `HyperWard.Wmi` (real) and an `InMemoryBackend` (test
  hook).
- **One backend per process.** `src/HyperWard.Broker/Program.cs:211-213` picks `InMemoryBackend` or `new WmiBackend()` once.
  `VmEventHub` takes the `IHyperVBackend` and an optional `IVmEventSource` (`WmiVmEventSource` is the real one)
  `[hyp: src/HyperWard.Broker/VmEventHub.cs:45]`.
- **One operation table.** `OpCatalog.All` is the single table; status words `verified` / `written`; `ProtocolVersion = 1`
  `[hyp: src/HyperWard.Core/OpCatalog.cs:52]`. Tests compare the table with the broker dispatch and `docs/mcp.md`, so any new
  operation family is a table change (AGENTS.md invariant "One operation table").
- **Broker transport.** JSON lines over a named pipe, request cap `MaxRequestChars = 64 * 1024`
  `[hyp: BrokerServer.cs:30]`. The caller pipe's DACL (`BrokerServer.BuildSecurity`, :125-140): deny `NetworkSid`, allow the
  service account FullControl, allow each configured caller SID ReadWrite. The caller is identified with `RunAsClient`
  (`Identify`, :353-372), mapped to a config entry by SID and group SIDs; unknown callers get `POLICY_DENIED`. A separate admin
  pipe (`<pipe>-admin`) is for approvals (`BuildAdminSecurity`, :146-155).
- **Policy.** Tiers `read`, `operate`, `provision`, `guest-exec`, `destructive` are independent grants, not a ladder
  `[hyp: docs/policy.md]`; default read-only; a policy narrows at run time and never widens; a VM scope limits the tiers above
  `read`. `read` is never limited by the VM scope (so `get_thumbnail` shows any VM to any reader, until a `console` tier exists;
  `docs/gui-design.md` 3.10 reserves one).
- **GUI.** `HyperWard.Gui` (WPF) and `HyperWard.Gui.ViewModels` are "a broker client only; nothing else references it"
  (`AGENTS.md`, `docs/architecture.md`). `HyperWard.Gui.ViewModels/Console/` holds `ConsoleLibrary`, `RdpvmApi`,
  `IRdpvmApi`, `FrameBuffer`, `ConsoleSession`: the Console window loads the sibling `rdpkit`'s `rdpvm_ffi.dll` and speaks RDP
  to a Hyper-V VM; `docs/gui-design.md` section 3.10 is the reserved console slot.
- **Guest access.** `GuestClient.FromStream(Stream, ...)` is the transport-independent seam; the carrier is chosen in
  `ConnectGuest` `[hyp: src/HyperWard.Native/GuestExports.cs:115-128]`. `docs/vsock-hyperward.md` in this repository is the
  existing design for reaching hyperward's Linux guest agent over hvworker's virtio-vsock model; it is separate from this note
  and this note does not repeat it.
- **Platform.** Broker, GUI and managed libraries are Windows-only `[hyp: docs/platforms.md]`.

## 2. What is NOT possible yet (as observed in `hvworker` today)

| Capability | State |
|---|---|
| Video device / framebuffer / pointer-and-keyboard input device | Not present. No crate models one `[hw: docs/layout.md crate map]`. A framebuffer or input channel in the control protocol is a reserved name only |
| Disk | The virtio block model exists as a library (`hvworker-virtio`); no CLI option attaches one; stage-1 `storvsc` gives the guest no disk `[hw: AGENTS.md]` |
| Network frame path | `--net` is a virtio echo peer. `netvsc` stage 1 answers the init handshake only; `netvsc` stage 3 (frame path) and an in-process switch (`crates/hvworker-netswitch`, untracked in the working tree) are **in progress** by other agents. Nothing in this note depends on them |
| Pause / resume | No pause, suspend or resume function was found in `vm.rs` (a grep for pause/suspend/snapshot returned nothing). **Unconfirmed** that WHP exposes a suitable partition-level suspend through `hvworker-sys` |
| Snapshot / save | Not present (`hvworker-sys` has dirty-page tracking and XSAVE state, d75a47d, "ignored tests have not been run"). Later |
| Cancel a running run on demand | Not found. `Vm::run` ends on deadline, power-off, halt or failure; the internal "cancels" counter is the monitor stopping its own processors. A `request_stop` handle is **missing** |
| Streaming console, stats or events | Missing. Console and serial bytes and all counters are in the `RunReport`, returned only after `run` ends |
| Long-lived run loop with commands | Missing. Runs are one-shot with a deadline |
| Windows guest | A plan only (`docs/windows-guest-plan.md`, `docs/windows-vmbus-needs.md`; "nothing run") |
| A real-guest check of `run` through the CLI | `AGENTS.md`: "`run` not yet exercised on a guest" |

## 3. The three options

### 3.1 Option (a): hvworker as an alternative backend behind `IHyperVBackend`

What it would look like: a class `HvWorkerBackend : IHyperVBackend` in a new assembly, selected in `Program.cs:211-213` and
in `HyperWard.Native`'s backend factory (**unconfirmed**: where the DLL chooses its backend was not read).

Fit against the interface:

- Roughly 40 of its ~53 methods have no meaning for hvworker today: disks, DVD, export/import, switches, NICs, checkpoints,
  `ModifyVm` fields, thumbnails (no video device), host settings. A full implementation is mostly `NotImplemented`
  (`ErrorCode.NotImplemented` exists, used for read-only attach). The interface is shaped around Hyper-V WMI objects.
- VM identity: `Guid vmId` is the Hyper-V VM id; an hvworker VM has none. The backend or broker would have to mint and persist
  ids, and ids from two backends share one namespace in `Policy.VmScope` and the disk ownership record.
- `CreateVm` / `ModifyVm` / `DeleteVm`: hvworker has no persistent VM object (a run is built from CLI flags and discarded). A
  create call would need a stored definition. That is new state outside the scope of this note.
- The broker holds exactly one backend (`Program.cs:211-213`). Using both Hyper-V and hvworker in one broker needs either a
  routing wrapper that dispatches by id, or two broker instances.
- Spawning: the backend would run inside the broker or the DLL. In DLL mode "the policy is a guard inside one process and not
  a boundary" (`AGENTS.md`), so a DLL-mode hvworker would start partitions under the caller's own rights with no boundary.
- Verification rules: every hvworker op would be `written` until a real-host record exists (invariant "Flip `written` to
  `verified` there and nowhere else"), and `AGENTS.md` here forbids partitions without the owner.

Changes by repo:

| Repo | Changes |
|---|---|
| hyperward | new assembly with the backend; routing wrapper or second broker; `OpCatalog` rows; id minting and persistence; `Program.cs`; `docs/policy.md` ; tests; the Python binding is unaffected for ops that exist |
| hvworker | as in option (c) anyway: a library or process API with a long-lived run and commands (section 2). Linking Rust into a NativeAOT/managed process means a C ABI or a child process; a child process is option (c) |

Verdict: (a) alone is not a standalone option, since the backend would still need a process boundary and a command protocol to
reach hvworker (see 3.3). As the *consumer* of (c) it can be thin (section 6).

### 3.2 Option (b): an optional GUI feature inside the WPF GUI

- The GUI is "a broker client only", built on `HyperWard.Broker.Client` and nothing else (`AGENTS.md`, `architecture.md`). Putting
  hvworker code or a worker launcher in `HyperWard.Gui` / `Gui.ViewModels` breaks that invariant and hands a UI process the right
  to start partitions: the GUI runs as the caller, not the service account, so it would start partitions with the user's rights,
  outside broker policy, audit and approval.
- A GUI that spawns workers also ties worker lifetime to the GUI window; closing the GUI would kill VMs, or orphan them.
- The existing console slot (`gui-design.md` 3.10) is already specified as backed by the broker (`get_thumbnail`) and for input
  by `rdpkit`; hvworker has neither video nor input devices (section 2), so there is nothing for such a pane to show except a
  serial text pane.

Changes by repo: hyperward: `HyperWard.Gui*` gains hvworker code and a launcher, violating the layering and the "nothing else
references it" line; hvworker: still needs the command protocol. Verdict: not recommended; it duplicates (c) in the worst place.

### 3.3 Option (c): vmconnect-style split

```
 GUI (WPF)   CLI / MCP / Python        hvworker-cli (standalone, unchanged)
    \             |                          |
     broker pipe (JSON lines, caller SID, policy, audit)         [existing]
                  |
        hyperward-broker  --- supervisor module (new) ---
                  |  spawn / supervise / kill, one child per VM
        +---------+---------+
   hvworker --serve   hvworker --serve        (one process, one partition each)
        |   control: NDJSON   |   console: raw bytes   (later: display, input)
```

Meaning: the process that owns the partition (the "worker") is separate from whatever shows it. Clients talk to a local pipe;
the worker can outlive a client. Today's `hvworker run` stays exactly as is (the standalone CLI, unchanged), and a new
long-lived mode is added beside it.

Changes by repo:

| Repo | Changes |
|---|---|
| hvworker | a new subcommand, e.g. `hvworker serve` (the existing `run` untouched), that builds a `Vm` and runs it on a thread while a control loop answers commands; a stop handle on `Vm`; a streaming console tap; a stats snapshot; a control-protocol crate (new, pure, `forbid(unsafe)`); `docs/layout.md`, `ROADMAP.md` rows. Named-pipe server in Rust needs `unsafe` or a dependency, see 5.2 |
| hyperward | supervisor module in `HyperWard.Broker` (spawn, watch, kill, abnormal exit cleanup); a typed client for the control protocol (likely a new small assembly, not in `Core`); a routing/composite backend or new operation family, section 6; `OpCatalog` rows; docs. GUI: no hvworker code; new broker ops are used through `Broker.Client` like any other |

## 4. Comparison

| Criterion | (a) backend only | (b) GUI feature | (c) split, then thin backend |
|---|---|---|---|
| Needs a long-lived hvworker run loop | yes | yes | yes (it is the work) |
| Fit with `IHyperVBackend` | poor: ~40 of ~53 methods meaningless; no VM ids | n/a | thin consumer only, section 6 |
| Keeps GUI "broker client only" | yes | **no** | yes |
| Policy, audit, approval apply | yes in the broker; **no boundary in DLL mode** | **no** (GUI's own rights) | yes in broker |
| Worker survives client exit | no unless a process boundary is added | no | yes (design choice, section 7) |
| hvworker usable standalone | only through the backend | only via the GUI | yes, CLI unchanged |
| Fault isolation (a bad guest takes one worker) | no (in-process) or needs (c) | no | yes, one process per VM |
| Reuses existing hyperward code | `Core` ops, `OpCatalog` | `Broker.Client` | broker, `Broker.Client`, `VmEventHub`, `ConfinedChild`/`JobObject` (reuse **unconfirmed**) |
| Verification burden | every op `written` | UI untested against a real worker | protocol testable with a fake worker, no partition |
| Cost | high (interface mismatch) | low, but wrong place | medium; staged |

The recommendation to test was: (c), with hvworker standalone and its CLI unchanged, then a thin optional hyperward backend
that speaks the control protocol, and the GUI stays a broker client only. **Tested against the code, it holds with one
correction**: the "thin backend" cannot be an `IHyperVBackend` that implements the whole interface (section 3.1); it is better
a routing wrapper over the existing backend plus a small separate operation family, section 6. The GUI-stays-a-broker-client
part holds, and (b) is the one option the code contradicts.

## 5. Security

### 5.1 Who may start partitions

Starting a partition is the highest-impact action of the whole design: it consumes host memory and CPU and, with `--probe`
or later devices, exposes host-side parsers to guest-chosen bytes. Proposed (not decided):

- Only the supervisor starts workers. Clients never spawn one in the broker deployment. A standalone user running
  `hvworker run` keeps working as today, under the owner-word rule of `AGENTS.md`.
- The broker applies its normal path: caller identified by SID, policy from config, audit record, optional operator approval
  on the admin pipe. Which tier a worker start needs is **OWNER QUESTION O1**.
- The worker's own account: the broker service account is in Hyper-V Administrators and so is powerful. Whether the worker
  runs as that account, or as a restricted account/token with a job object, is **OWNER QUESTION O2**. Whether WHP needs
  elevation or group membership on the host: **unconfirmed**.

### 5.2 Control channel and ACL

Two transports, both proposed; the owner chooses (O6):

1. **Child's stdio (broker-spawned).** The broker creates the child with redirected stdin/stdout as anonymous pipes. No name,
   no ACL surface, readable only by the parent, and EOF on stdin is a natural "supervisor is gone" signal. Binary console data
   needs its own pipe pair or framed multiplexing (5.3).
2. **Named pipe (standalone attach, vmconnect style).** `\\.\pipe\hvworker-<instance-id>` with a DACL built like
   `BrokerServer.BuildSecurity` `[hyp: BrokerServer.cs:125-140]`: deny the network SID, allow the owner and the supervisor
   account. Single-instance enforcement through "first pipe instance" semantics: **unconfirmed** for the Rust side.
   `unsafe` is forbidden outside `hvworker-sys` (`AGENTS.md`); a Rust named-pipe *server* with an explicit DACL needs
   `unsafe` Win32 calls, so either the code goes in `hvworker-sys` (a decision about `PLAN.md` D2: **O7**), or the **direction is
   inverted**: the supervisor (C#, which already builds pipe ACLs) creates the pipe and the worker connects out as a client.
   Whether `std::fs::OpenOptions` can open a named pipe client end without `unsafe` is **unconfirmed** but widely done.

Peer identity on a named pipe the worker serves would use the same `RunAsClient` technique as `Identify`; from Rust that is
`unsafe` again, so the inverted direction (supervisor is the server and identifies nobody but its own child) is attractive.

### 5.3 Per-VM auth and tokens without storing secrets in repositories

- A per-instance random token, generated by the supervisor at spawn from the OS CSPRNG, delivered to the worker through the
  child's stdin or an inherited handle, never argv (visible to other processes) and not a file in either repository.
  Environment variables are readable by same-user processes; avoid them.
- The token is a second factor behind the pipe ACL: it makes a stray process of the same account unable to talk to a worker it
  did not spawn. It is not stored in config; it lives in the supervisor's memory for the life of the worker.
- No secret is ever a guest-visible value. Guest output is untrusted data, as in hyperward ("Guest output is untrusted data and
  is marked as such"): console bytes and KVP values must reach clients as data (bounded, escaped by the client), not as
  instructions.
- `hvworker-guestlink` binds `127.0.0.1` only and its port has no access control (`AGENTS.md`); the control protocol must not
  reuse that loopback port style.

### 5.4 Policy tiers

hyperward's tiers stay independent grants. Mapping proposals, none decided:

| Control operation | Existing tier it resembles | Note |
|---|---|---|
| list workers, get stats, read console output | `read` | the console stream shows guest output; today `read` is not VM-scoped, the same weakness as `get_thumbnail` |
| graceful shutdown, force stop, pause, resume | `operate` | |
| start a worker (spawn, a partition appears on the host) | none fits cleanly | **O1** |
| console input | `guest-exec` (matches "type and click at a VM's console", `docs/policy.md` "Console input") | |
| kill a worker holding unsaved state | `operate` or `destructive` | **O3** |

**OWNER QUESTION O1.** Is "may start an hvworker partition" a new tier (for example `hvworker`), a separate grant outside the
tier list, or covered by `provision` or `operate`? A new tier changes `Policy`, `OpCatalog`, `docs/policy.md`, the broker config
schema and the GUI's policy page. Listed, not decided.

## 6. What the hyperward side could look like

Not an `IHyperVBackend` that implements everything. Two smaller pieces, to be tested against the interface once the protocol
exists:

1. **Routing wrapper over `IHyperVBackend`**: wraps the WMI backend; `ListVms` merges in worker-run VMs (ids minted and kept
   by the supervisor, unconfirmed how to persist), `SetPower` for a worker id maps to protocol start/stop/pause/resume,
   everything else for a worker id throws `NotImplemented`. Event delivery implements `IVmEventSource`, so `VmEventHub`
   and `subscribe` keep working `[hyp: VmEventHub.cs:45]`.
2. **New operation rows** for what Hyper-V has no analogue for: `worker_console_attach`, `worker_stats`, and a way to start a
   worker from a stored definition. They enter `OpCatalog.All` with status `written`.

The GUI sees only broker ops through `HyperWard.Broker.Client`, as for every screen in `docs/gui-design.md`. A serial console
pane would be a new GUI screen over a new broker op; no hvworker type is referenced by the GUI.

## 7. Lifecycle

| Event | Proposed behaviour |
|---|---|
| Spawn | supervisor validates the request against policy, mints an instance id, starts the child in a job object (hyperward already has `JobObject.cs` and `ConfinedChild.cs`; reuse **unconfirmed**), hands over the token, waits for a `hello` or times out |
| Supervise | worker emits a `state` event on each change and a heartbeat; supervisor times out a silent worker |
| Single instance per VM | supervisor keeps a table by VM id and refuses a second start; the worker additionally holds an OS-level exclusive object named by the instance id (named pipe first instance or mutex), so two supervisors cannot both start it. Cross-supervisor behaviour **unconfirmed** |
| Stop | graceful: send the shutdown IC request (`ShutdownControl::request`, which exists), wait a bounded time for `Ending::GuestPoweredOff`, then force: needs the missing stop handle (section 2). The bound is a caller-chosen value in the request, not a default fixed here |
| Kill | supervisor terminates the process; the OS releases the partition handle (`Partition` has a `Drop` calling `WHvDeletePartition`, `[hw: hvworker-sys/src/lib.rs:247-252]`, but a terminated process does not run `Drop`; whether Windows tears the partition down on handle close is **unconfirmed**) |
| Abnormal-exit cleanup | job object `KILL_ON_JOB_CLOSE` semantics for children when the broker dies: **unconfirmed**; partitions left behind by a dead worker: **unconfirmed** whether any can exist |
| Orphan detection | on broker start, enumerate worker processes by image name and instance id; no state file in the repository; a worker that sees its control channel EOF for longer than a caller-set grace stops itself |
| Detach | a client disconnecting from the control pipe does not stop the VM; it is a design choice (vmconnect-like) and **O4** asks whether it is wanted |

## 8. Resource caps

Reuse what `hvworker` already enforces and report through existing counters (`AGENTS.md`): 256 GPADLs and 256 open channels;
1024 KVP items per pool; a 1 MiB console transmit; a 128 MiB block request; 4096 pending vsock control packets; for probes 4096
packets, 1 MiB and 1024 events undrained; an outbox of `MAX_OUTBOX` = 256 messages per vCPU (`outbox_dropped`); a VMBus log of
2000 lines (`vmbus_log_dropped`, `post_refusals`); IC ring reads of 64 packets per pass and 4096 bytes per packet; a UART output
of 4 MiB (`serial_dropped`); probe memory 64 KiB per operation, 64 operations per call, 16 MiB and 1024 operations per poll
(`PollBudget`, `ProbeStats`); `ram_limit` of 0xC000_0000 with a PCI device, else 0xFEC0_0000. The CLI limits vCPU count
(`MIN_CPUS`..`MAX_CPUS`), `--mem-mib` (`MIN_MEM_MIB`..`MAX_MEM_MIB`) and `--timeout-secs` (1..`MAX_TIMEOUT_SECS`); the control
protocol should reuse `RunOptions` validation (`cli::parse`) rather than restate limits.

New bounds the control plane itself needs, each of which is a host choice with a counter (owner decides the values, **O5**):
control-message size; connected clients per worker; console scrollback ring; per-client console send queue; stats and event
rate. A `serve` mode has no `--timeout-secs` deadline by nature, so a maximum lifetime is **O5** too. hyperward's own limits
(`memory_mb`, `processors`, `vms` in `HYPERWARD_POLICY_LIMITS`) would have to apply to a worker start; whether they do is part
of **O1**.

## 9. Protocol sketch

### 9.1 Framing and negotiation

- **Control**: UTF-8 JSON, one object per line (NDJSON), as the broker does; maximum line size a new cap (hyperward uses
  64 KiB; reusing that is a proposal, not an observation). Requests carry an `id`; replies carry the same `id`; events carry no
  `id`. Unknown members of a request are refused (broker typed requests refuse them; the envelope itself does not, owner decision
  D9 in hyperward).
- **Console**: a separate byte stream (second pipe, or the second stdio pair), raw guest bytes in, raw input bytes out, no
  JSON. Not multiplexed on the control channel so that a stalled reader cannot delay control replies.
- **Later**: `display` (framebuffer) and `input` channels as further named streams, announced in `hello.channels`; nothing exists
  to feed them today (section 2).
- **Version negotiation**: the worker speaks first (as the guest agents do): `{"event":"hello","proto":[1],"worker":"hvworker",
  "build":"..."}`; the client answers `{"op":"hello","proto":1,"token":"..."}`; the worker replies with the chosen version and
  the capability list (`caps`: for example `"shutdown"`, `"console"`, `"balloon"`, `"kvp"`, `"probe"`). A mismatch is an error and
  a close. Capabilities, not version numbers, say what a build supports, so an old client works with a new worker.

### 9.2 Messages

```json
{"id":1,"op":"start","vm":{"kernel":"wsl","initrd":"builtin-kvp-daemon","cpus":2,"mem_mib":256,
  "cmdline_append":"...","devices":{"console":true,"shutdown":true,"kvp":true,"balloon":false}}}
{"id":1,"ok":true,"state":"starting"}

{"id":2,"op":"status"}
{"id":2,"ok":true,"state":"running","elapsed_ms":0,"ending":null,"caps":["shutdown","console","kvp"]}

{"id":3,"op":"stop","mode":"graceful","grace_ms":0,"then":"power_off"}
{"id":3,"ok":true}
{"event":"state","state":"stopping","reason":"shutdown_requested"}
{"event":"state","state":"stopped","ending":"guest_powered_off","exit_code":0}

{"id":4,"op":"pause"}            {"id":5,"op":"resume"}
{"id":6,"op":"stats"}
{"id":6,"ok":true,"stats":{"exits":0,"vp_exits":[],"wake_counts":{},"serial_dropped":0,"vmbus_log_dropped":0,
  "post_refusals":0,"outbox_dropped":0,"probe_stats":{}}}

{"id":7,"op":"console_attach","replay":true,"max_replay_bytes":0}
{"id":7,"ok":true,"stream":"console","replayed":0,"dropped_before":0}
{"id":8,"op":"console_detach"}

{"id":9,"op":"kvp_get","pool":0,"key":"..."}      {"id":10,"op":"kvp_enumerate","pool":0,"index":0}
{"id":11,"op":"probe_report"}
{"id":12,"op":"snapshot"}        // later; reserved name, not implemented

{"id":13,"ok":false,"error":{"code":"INVALID_STATE","message":"..."}}
```

The numeric `0` values above are placeholders, not proposed limits. Field names mirror existing `RunReport` members (`ending`,
`serial_dropped`, `vmbus_log_dropped`, `post_refusals`, `outbox_dropped`, `probe_stats`) so a client does not learn a second
vocabulary. Error codes would reuse hyperward's `ErrorCode` names (`INVALID_STATE`, `POLICY_DENIED`, `NOT_IMPLEMENTED`, ...).

### 9.3 Console with backpressure and bounded scrollback

- The worker keeps a ring of recent console/serial bytes (a new cap, **O5**); `console_attach` with `replay` sends the ring,
  then live bytes. The reply states `dropped_before`, the number of bytes that scrolled out before the client attached, so no
  loss is silent (matches the hvworker rule: "do not drop anything silently").
- Each attached client has a bounded send queue. A client that does not read is dropped (not allowed to stall the VM), with a
  `console_dropped` count reported in `stats`, like `serial_dropped` today. Today the console bytes go to `RunReport` after the
  run; making them stream means a tap in the monitor on the UART and virtio console output paths. Where exactly: **unconfirmed**.
- Input: `ConsoleInput::push` already exists and wakes the monitor. Console input is a `guest-exec`-like action (5.4).

### 9.4 What each message needs in hvworker

| Message | Exists today | Missing |
|---|---|---|
| `start` | `Vm::boot_linux_with_config` and `VmConfig`, `cli::parse` validation | a `serve` entry that builds from a message rather than argv |
| `stop` graceful | `ShutdownControl::request` | a bounded wait; a force-stop handle on `Vm` |
| `stop` power-off | none (only deadline) | cancel handle on the run loop |
| `pause` / `resume` | none found | a WHP suspend path; **unconfirmed** |
| `stats` | `RunReport` fields | a snapshot while running (report is built when `run` returns; `Vm::report(ending, elapsed)` is `pub`, `vm.rs:2153`, but needs access to the monitor while `run` holds `&mut self`) |
| `console_attach` | `console_output` and `serial` only after the run | a streaming tap with a ring |
| console input | `ConsoleInput` | none |
| `kvp_*` | `KvpStore` codec; guest daemon initrd | a live host-side query: **unconfirmed** |
| `probe_report` | `probe_report_text(&RunReport)` | live snapshot |
| balloon | `BalloonControl` | a message for it |
| `snapshot` | none | later |

## 10. Staged migration with done-criteria

Each stage is complete only when its criteria are met and recorded; stages 2 and later that start a partition each need the
owner's word in chat in that session (`AGENTS.md`).

| Stage | Work | Done when |
|---|---|---|
| 0 | Owner answers O1 to O7 | answers recorded in this note or `docs/plan.md` |
| 1 | hvworker: a pure control-protocol crate (messages, framing, version negotiation) with a **fake worker**; no partition | the four gates pass; message round-trip and malformed-input tests, including a line over the cap, an unknown member, a wrong version and a bad token; a test broken once to watch it fail (`AGENTS.md`) |
| 2 | hvworker: `serve` mode against a fake `Vm` trait object; stop handle and streaming console tap designed with the real `Vm` | unit tests with the fake; `hvworker run` byte-for-byte unchanged (existing 27 unit tests and smoke test still pass) |
| 3 | hvworker: `serve` against the real `Vm`, one partition, within the approved envelope (1 partition, at most 2 vCPUs, 256 MiB, 60 s, no disk or network) | owner present; start, console, graceful stop, power-off, stats observed on a real guest and recorded (`docs/vmbus-observed.md` style); no leaked partition afterwards |
| 4 | hyperward: supervisor and typed protocol client against the **fake worker** only; broker ops `written` | `dotnet build` and `dotnet test` pass; `OpCatalog` and `docs/mcp.md` agree; policy test for the O1 answer; no partition |
| 5 | hyperward: routing wrapper and `subscribe` events for worker VMs; GUI screens only through `Broker.Client` | broker tests; GUI view-model tests with the in-memory path; no hvworker type referenced from `HyperWard.Gui*` (a test or a project-reference check) |
| 6 | Real-host run of stage 4 and 5 with a real worker | owner present; recorded in the format of `real-host-verification.md`; only then may a row become `verified` |
| 7 | Later: display and input channels, snapshot, disks, network | blocked on the devices that do not exist yet (section 2; netvsc stage 3 and the in-process switch are in progress) |

## 11. Risks

1. **Interface mismatch** pushes work into hyperward's `Core`; mitigated by keeping workers outside `IHyperVBackend` (section 6).
2. **A new, long-lived process mode in a research prototype** whose `run` "has not been exercised on a guest" (`AGENTS.md`);
   the control plane would be built on an unproven run path.
3. **`unsafe` boundary**: a named-pipe server with an ACL pulls Win32 code toward `hvworker-sys` (O7).
4. **Partitions leaking** after an abnormal exit or kill; whether the OS reclaims them is unconfirmed.
5. **Stalled client** stalling the VM or the control loop; mitigated by bounded queues, separate console stream and drop-with-count.
6. **Privilege**: a worker under the broker's account runs a WHP partition with Hyper-V Administrator rights (O2).
7. **Console tier gap**: `read` already exposes screens; adding a console stream under `read` widens that known exposure.
8. **Version drift** between two repositories: capability lists and a `proto` number are the mitigation; `OpCatalog.ProtocolVersion`
   (hyperward) and the worker `proto` are separate numbers.
9. **Windows-only**: broker and GUI are Windows-only already; no new cost, but worker on another host OS is not in scope.
10. **Concurrent agents**: netvsc stage 3 and the in-process switch are in progress in this tree; the `Vm` surface they touch
    (`netvsc.rs`, `probe.rs`, `hvworker-netswitch`) may change under a `serve` mode.
11. **Test envelope**: the approved envelope has no disk or network, so the first real-host runs prove only console, shutdown,
    stats and KVP.

## 12. Unconfirmed list

- Whether WHP needs elevation or a group membership; the exact rights a worker needs.
- Whether Windows tears down a partition when its owner process is terminated.
- Whether a Rust named-pipe client end opens without `unsafe` through `std::fs::OpenOptions`; whether first-instance
  semantics are reachable from safe Rust.
- Whether hyperward's `JobObject` / `ConfinedChild` can be reused for a long-lived child (they are used for one-shot CLI children;
  only their file names were read).
- Where `HyperWard.Native` chooses its backend (DLL mode); only the broker's selection was read.
- Whether WHP provides a partition-level suspend usable for pause/resume; whether `hvworker-sys` wraps it.
- Whether a live host-side `KvpStore` query is reachable during a run.
- Where in the monitor a streaming console tap would attach, and whether `Vm::report` can be called during `run`.
- How worker VM ids would be persisted, and cross-supervisor single-instance behaviour.
- Whether `RunReport::console_output` is bounded other than by the 1 MiB console transmit cap.
- The whole of section 9 is a sketch: no field name, op name or framing has been implemented or tested.

## 13. Owner questions (decided: none)

**Update 2026-12-20 to 2026-12-21: O1 to O7 are decided.** The heading above records the state when this note was written. The owner
was shown a plain-language table of O1 to O7, each with a recommended default, and answered "accept all seven defaults". O8 to
O10 stay open. No partition run is authorised by these answers.

| # | Decided |
|---|---|
| O1 | A separate grant for starting a VM, outside the five tiers, with CPU, memory and VM-count limits applied |
| O2 | A worker runs as a restricted account or token inside a job object; which rights WHP needs is unconfirmed and needs a test |
| O3 | A forced kill of a worker is `destructive` |
| O4 | A worker stops when its supervisor stops; closing a client or viewer leaves it running |
| O5 | Fixed conservative bounds: 64 KiB per control line, 4 viewers per worker, 1 MiB console scrollback, 256 KiB queue per viewer, 100 events a second, 30 s shutdown wait before a forced stop, no maximum lifetime (proposed values, not measured) |
| O6 | The control channel is the worker's standard input and output, held by the supervisor |
| O7 | No new `unsafe` for named pipes in `hvworker-sys`; a client-facing pipe belongs to the supervisor side |

- **O1.** Is "start an hvworker partition" a new policy tier, a separate grant outside the five tiers, or covered by `provision`
  or `operate`? Do hyperward's limits (`memory_mb`, `processors`, `vms`) apply to a worker start?
- **O2.** Under which account does a worker run: the broker's service account, or a restricted account or token inside a job
  object?
- **O3.** Is a forced kill of a worker `operate` or `destructive`?
- **O4.** Should a worker outlive its supervisor and clients (vmconnect-like detach), or stop when the supervisor goes away?
- **O5.** Values of the new bounds: control line size, clients per worker, console scrollback, per-client queue, event rate,
  maximum worker lifetime (a `serve` mode has no deadline); and the graceful-stop wait before power-off.
- **O6.** Control transport: child stdio (broker-spawned only), a named pipe (standalone attach too), or both; and, for a named
  pipe, which side is the server.
- **O7.** May `unsafe` for a named pipe go into `hvworker-sys` (a change to `PLAN.md` D2), or must the pipe server live in the
  supervisor?
- **O8.** Where does the supervisor live: inside `hyperward-broker`, or a separate service that the broker talks to?
- **O9.** Does the optional hyperward integration live in the hyperward repository, in hvworker, or in a third repository, and
  which side owns the protocol definition?
- **O10.** Is a separate `console` tier (reserved in `docs/gui-design.md` 3.10) to be introduced before a console stream is
  exposed to clients?
