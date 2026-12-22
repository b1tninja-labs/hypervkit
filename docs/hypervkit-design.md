# Design: `hypervkit`, an all-Rust replacement for hyperward built on hvmkit

Written 2026-12-21. **A design document. Documents only: no source file, crate, repository, flag, test or other document was
created or changed, no partition, VM or script was started, nothing was downloaded, and nothing was pushed.** Other agents are
editing `crates/` and other documents; this file is the only thing this pass wrote.

`hypervkit` is a working name (the owner's remark of 2026-12-20, `docs/targets/windows.md` 7.12). It means: the control plane, the
front ends and the guest agents that make hvmkit usable the way hyperward makes Hyper-V usable, with no C#, no WMI and no
Hyper-V host service layer.

## 0. Status, sources and how to read the claims

**Decided by the owner in chat, 2026-12-20** (recorded in `docs/targets/windows.md` 7.14 and 7.15 and in the amendments to D7, D8
and D10 of `docs/architecture-layering-2026-12-20.md`): a hyperward replacement is in scope; it is **all Rust** (no C# front ends,
no C# or C guest agents). **Decided 2026-12-20 to 2026-12-21** (`docs/control-plane-design.md` section 13): O1 to O7, "accept all
seven defaults". **Decided 2026-12-21 (owner in chat, "answer O8 to O10 with the defaults", then "Answer Q1 to Q14 with the defaults"):** O8 to O10 take the defaults of 12.1 (one Rust service that is also the broker; hypervkit owns the protocol; a `console` tier before any console stream is exposed). Q1 to Q14 take their defaults (12.2): K1 as the owner's default (**the repository is not created**; creating it is still the owner's act), hyperward left alone, the hand-written bounded parser with blocking threads, no GUI toolkit chosen (T0), the relay as a P2 channel. Each default is a deferral, so the repository, the profile form's final shape and the toolkit are still to be built or measured. **Stale elsewhere (2026-12-21):** the `AGENTS.md` sentence that O1 to O10 are open, section 13 of `docs/control-plane-design.md` (O8 to O10 are listed open), D7 of `docs/architecture-layering-2026-12-20.md` ("answers none of O1 to O10") and `docs/targets/windows.md` 7.14 ("does not answer O1 to O10") predate these answers and say otherwise; this document did not edit them. The owner confirmed in chat that they gave the O8 to O10 and Q1 to Q14 answers, so they are recorded here as decided, not pending. Nothing here authorises a partition run.

| Tag | Meaning |
|---|---|
| **read** | read in full or in the stated part on 2026-12-21: `AGENTS.md` (hvmkit), `docs/targets/windows.md` 7.12 to 7.15 and 8 and 9, `docs/architecture-layering-2026-12-20.md`, `docs/control-plane-design.md`, `docs/vsock-hyperward.md` (first 200 lines), `D:\code\hyperward\src\HyperWard.Core\OpCatalog.cs`, `D:\code\hyperward\docs\architecture.md`, `D:\code\hyperward-rs\PLAN.md` |
| **not read** | no code of hvmkit or hyperward was opened by this pass, only the documents above. So the first version of this document had no request or reply field of hyperward's protocol beyond `OpCatalog`. **Corrected 2026-12-21** from three read-only checks made by another session (a subagent report of `OpCatalog.cs`, `docs/policy.md`, `Models.cs` and `BrokerClient`/`BrokerTransport.cs`; of `crates/hvmkit-monitor/src/vm/`; and of `hyperward-rs` and `hvmkit-guestlink`); those facts are now marked **checked** and carry the reporter's file and line references, which I did not re-open. Statements about hvmkit's code are otherwise quoted from the documents and **must be re-checked** before any step starts: the working tree is edited by other agents |
| **checked** | reported by the 2026-12-21 read-only checks above (source named; line numbers are from the working tree of that day and may have moved) |
| **unconfirmed** | from memory or inference; nothing read. Collected in section 13 |

Figures quoted from documents keep their dates; none was re-measured. Every new bound below is "the host's choice, with a
counter" (`AGENTS.md`), a proposal and not an observed value.

## 1. What this document asks for, and what it leaves alone

It specifies: the parity list against hyperward's operations (2), the components (3), the process model (4), the control protocols
and the serialised machine profile (5), the repository options (6), what must change in hvmkit (7), policy, audit and approval
(8), a staged plan with tests (9), the guest agents (10), the GUI and viewer options (11), the owner questions (12), the unconfirmed list (13), risks (14) and what was not done (15).

It does **not** change D6 (one worker process per VM), the layer rules (downward only; L0 to L2 never depend on L5), the
invariants of `AGENTS.md` (no partition without the owner's word, loopback-only relay with an empty allow-list, no guest binary in
any tree, never push), or the rule that **only the VM-facing crate `hvmkit-sys` holds `unsafe`** in hvmkit. hypervkit needs its
own Win32 code (section 3.3); how that is confined is an owner question (Q4).

**The hard limit has not moved:** only Linux and Multiboot guests run today, and "no Hurd or Windows guest has run" (`AGENTS.md`).
hypervkit can manage those and nothing else until a Windows boot path exists. Everything Windows-specific below (the Windows agent,
enhanced console, Windows IC policies) is design for a target that cannot be tried.

## 2. Parity list against hyperward's 53 operations

Source: `OpCatalog.All` (**read**). The status words below are my classification, not hyperward's: **first** (the first usable
replacement), **later** (meaningful, blocked or not needed first), **never** (no meaning without Hyper-V, or no mechanism in
hvmkit; revisit only on a stated trigger). Tier is hyperward's (`read`, `operate`, `provision`, `guest-exec`, `destructive`);
hypervkit keeps the five tiers as independent grants and adds the grants of section 8.

Counts: **21 first, 26 later, 6 never = 53** (counted from the tables below; the classification is a proposal for the owner). Revised 2026-12-21 after the checks: the 8 `guest_*` operations stay in the first set but are **blocked on stage H9** (they need the Rust agent over virtio-vsock, never run), so the first set that can exist after H7 is 13 operations; `attach_vm_disk` and `detach_vm_disk` are definition edits and move to first (folded into `modify_vm`); `export_vm` and `import_vm` move to later, because section 2.3 itself wants a definition bundle. The earlier count was 19, 26 and 8; the total of 53, each operation once and the tiers were confirmed correct.

### 2.1 First

| Operation | Tier | What it becomes in hypervkit |
|---|---|---|
| `whoami`, `capabilities`, `audit_tail` | none, none, read | the broker's own; `capabilities` returns the one operation table (section 5.3) with `backend: "hvmkit"` |
| `list_vms` | read | the stored definitions, each with its live state (hyperward's `VmInfo` is `Id`, `Name`, `State`, `Generation`, `MemoryAssignedMb`, `UptimeSeconds`, **checked**; hypervkit's states and their mapping to `expect_state` are in 5.3) and its worker's id; VM ids are UUIDs minted by the supervisor (hyperward ids are `Guid`) |
| `vm_power` | operate | hyperward's `PowerAction` wire names are `start`, `shutdown`, `turn_off`, `save`, `pause`, `resume`, `reset` (case, hyphen and underscore ignored; **checked**). Mapping: `start` (also needs the `launch` grant, O1) and `shutdown` (graceful: the shutdown IC request, then a bounded wait, O5: 30 s default, then the caller chooses) are first; `turn_off` is a forced stop and is **refused here** in favour of `vm_kill` (destructive, O3), because tier is per operation; `pause` and `resume` are later (7.4) and `NOT_IMPLEMENTED` until then; `save` and `reset` are `NOT_IMPLEMENTED` (no snapshot, no reset mechanism). `expect_state` kept. Forced stop is its own operation below, because tier is per operation |
| `subscribe` | read | streams state, ending and counter events on the same connection after one reply (kept, `Streams`) |
| `get_vm_settings` | read | the stored definition (profile plus run inputs, 5.4), not a WMI object |
| `create_vm` | provision | **writes a definition**; starts nothing and needs no `launch` |
| `modify_vm` | provision | edits a definition, only in state `Off` (`expect_state: Off`); a field that needs a feature that does not exist is refused `NOT_IMPLEMENTED`, as hyperward does for its own gaps |
| `list_vm_disks` | read | disks named by the definition |
| `attach_vm_disk`, `detach_vm_disk` | provision | definition edits, only in state `Off`, the same mechanism as `modify_vm` (moved here from later, 2026-12-21). Read-only is the default; a writable disk needs the owner's word; hyperward itself refuses `read_only` as unimplemented |
| `delete_vm` | destructive | deletes the definition. **Requires `name` on the wire, the exact current name (ordinal comparison; the library parameter is `confirmName`), as confirmation** (hyperward's rule, **checked**; the first version omitted it). **Never deletes a disk file** (default; Q10) |
| `guest_open`, `guest_hello`, `guest_start`, `guest_read`, `guest_write`, `guest_resize`, `guest_kill`, `guest_close` (**first, blocked on H9**) | guest-exec on open, start and write; none on the rest, as hyperward | the same eight operations (shapes in 5.3), same ownership rule (a session belongs to the caller that opened it), over the frame protocol to a Rust agent (10). Carrier: virtio-vsock for Linux (`docs/vsock-hyperward.md`, **never run**); hvsock for Windows (cannot run) |

New first-set operations with no hyperward analogue (each is a row in the table of 5.3, status `written` until a real run):
`vm_kill` (destructive, O3), `console_attach`, `console_detach` (a `console` grant, O10), `console_write` (guest-exec),
`vm_stats` (read), `vm_events` is `subscribe`, `worker_list` (read, debugging), `definition_validate` (read, runs the pure validator
and starts nothing).

### 2.2 Later

| Operation(s) | Why later | Trigger |
|---|---|---|
| `get_thumbnail`, `get_screen_size` | needs a display channel from the worker; `--framebuffer` and `--fb-snapshot` exist, but no streaming display or protocol | display channel (section 5.2) |
| `type_text`, `press_keys`, `press_ctrl_alt_del`, `type_scancodes`, `move_mouse`, `click_mouse`, `scroll_mouse` | need a keyboard and pointer device; `VmConfig::windows_display` (synthetic video, HID, keyboard) has no flag and no run, and nothing models one for Linux | an input device with a run recorded; until then serial input is `console_write` |
| `get_guest_info` | hyperward reads it through Hyper-V IC data; hvmkit has a KVP store and a guest daemon initrd, and whether a live host-side query exists is **unconfirmed** | live KVP query or the agent's own report |
| `copy_file_to_guest` | hyperward uses the file-copy integration service; that service is not offered (W5, default no) | replaced by agent file operations, not by the IC service |
| `export_vm`, `import_vm` | no Hyper-V export format; the operation is a **definition bundle** (definition plus references, no disk contents by default), which has no hvmkit mechanism designed | an owner request for definition bundles (Q10) |
| `create_vhd` | image creation; today disks are existing regular files of whole 512-byte sectors, the Windows disk is never written | a write policy for images (W12, Q10) |
| `list_vm_dvd_drives`, `add_vm_dvd_drive`, `insert_vm_dvd`, `eject_vm_dvd`, `remove_vm_dvd_drive` | an optical drive needs ATAPI (B-Q4), not built | ATAPI model |
| `list_vswitches`, `create_vswitch`, `delete_vswitch` | hvmkit's switch is **in one process**; a switch across two workers needs a switch process or a supervisor-owned switch, not designed | a design of cross-worker networking (section 14) |
| `list_vm_nics`, `add_vm_nic`, `connect_vm_nic`, `remove_vm_nic` | follow the switch | same |

### 2.3 Never (for now)

| Operation(s) | Reason | Revisit when |
|---|---|---|
| `list_checkpoints`, `create_checkpoint`, `apply_checkpoint`, `delete_checkpoint` | no snapshot or save in hvmkit (`control-plane-design.md` section 2); refused `NOT_IMPLEMENTED` | the worker can save and restore state |
| `get_host_settings`, `set_host_settings` | Hyper-V host settings (WMI); hypervkit's own settings are a file and `capabilities` | never as named; a hypervkit settings op is a new row |

### 2.4 What parity does not cover

hyperward also has a Python binding and an MCP server, a C ABI and a WPF GUI (**read**, `architecture.md`). "All Rust" and "no C#"
leave the Python layers' fate open (Q2, Q3): the MCP server speaks to a broker through a library, so a hypervkit broker that speaks
hyperward's JSON-lines protocol shape for the shared operations would be reachable by it unchanged (5.3, compatibility option).
The C ABI (DLL mode, where policy is "a guard inside one process, not a boundary") is **never** built: hypervkit has no DLL mode,
because a DLL that starts partitions under the caller's rights is the weakness `control-plane-design.md` 3.1 already named.

## 3. Components

```
 clients (no rights of their own)                       supervisor + broker (one service, holds the rights to start workers)
 ------------------------------                         ------------------------------------------------------------------
 hvkit-cli  (binary `hvkit`)   --\                      hvkit-broker: caller identity, policy, audit, approval, session table
 hvkit-gui  (later)             --+-- client pipe ---->  hvkit-supervisor: definition store, worker table, spawn, supervise, events
 hvkit-viewer (console, display)--/    JSON lines             |   one child per VM, job object, restricted token (O2)
 other Rust programs (library) -/                           |  worker pipe = child's stdin/stdout, framed (5.2)
                                                       hvkit-worker  (binary: hvmkit-monitor + a `Control` adapter)  one partition each
                                                              |  vsock / hvsock relay (hvmkit-guestlink)
                                                       guest:  hvkit-agent-linux, hvkit-agent-windows   (separate artefacts)
```

Everything left of the worker is new. The worker is hvmkit's VMM with a new adapter and no new device model.

### 3.1 Supervisor and broker (`hvkit-supervisor`, `hvkit-broker`, one service process)

- **Why one process:** O8 asks whether the supervisor lives inside `hyperward-broker` or beside it. With hyperward's C# broker out
  of the picture (all Rust), the question collapses: the broker *is* the supervisor's front door. They are two library crates and
  one binary (`hvkit-service`), so the policy code can be tested with no OS (9, H3). Default for O8: one service.
- **Supervisor:** the definition store (section 5.4), the worker table (one row per VM: id, definition, state, pid, token, start
  time, viewer count), spawn and supervise (heartbeat, silent-worker timeout, exit classification), the single-instance rule (a
  second `start` of a running VM is `INVALID_STATE`), orphan detection at start-up (O4: workers stop when the supervisor stops, so a
  worker found alive with no supervisor is a leak to be killed and counted), and the event hub behind `subscribe`.
- **Broker:** caller identification from the pipe connection (the equivalent of hyperward's `RunAsClient` and SID-to-config map,
  **read** in `control-plane-design.md` 1.2), the per-caller policy, the audit file, the approval hold and the admin pipe
  (`<pipe>-admin`), request validation and size cap (64 KiB per line, O5), and guest-session ownership.
- **The policy engine is pure** (inputs: caller identity, request, definition, current state; output: allow, deny with a named
  reason, or hold for approval): no I/O, so a table test can cover tier by operation by state (9, H3).
- **Hostile input:** every line from a client is hostile (a same-machine process of another account is the threat model of the
  pipe); every byte from a guest or a worker is hostile too. Guest-originated text reaching a client (console bytes, KVP values,
  agent output) is marked as untrusted data and cleaned by the client library, as hyperward does (**checked**: `hyperward-rs` `text.rs`, 68 lines, depends on `unicode-general-category`; reuse of the pattern or the file is a question for H1).

### 3.2 Client library, CLI

- **`hvkit-client`:** an async-free or minimal-runtime client of the broker protocol (5.3); typed requests and replies, reconnect
  rules, event stream, text cleaning. A runtime dependency decision (a tokio-like runtime or blocking threads) is Q5; hyperward-rs
  used tokio (**read**, its `PLAN.md`; **checked**: the crate set is tokio, serde, serde_json, clap and unicode-general-category, about 2.1k lines, edition 2024, written for hyperward's C# broker protocol v1). **Reusing `hyperward-rs` as it stands would overturn the Q5 default** (blocking `std` I/O, the bounded hand-written parser J1, no dependency): its serde parsing is unbounded in depth, member count and duplicate keys, and its `request.rs` (350 lines) is hand-written per command because it deliberately has no argument schemas (its D4, row `conf.argschema`), so it is a pattern, not reusable code.
  **Reusable regardless (checked):** the untrusted-text cleaner `text.rs`; the line reader's cancel-safe newline search and the pipe-open retry in `wire.rs`; the conformance-test pattern (every operation is a command or call-only); the exit-code mapping; and `protocol.rs`'s `OpInfo` (`op`, `tier`, `names_vm`, `status`, `unimplemented`, `expect_state`, `streams`), which is the compatibility option of 5.3. The argument-schema half of the `OPS` table is new work. The default here is blocking `std` I/O with one reader thread per connection, because the
  client has few connections and the repository's habit is few dependencies; the cost is no `async` for embedders.
- **`hvkit-cli`, binary `hvkit`:** commands for the first set (`list`, `define`, `show`, `start`, `stop`, `kill`, `status`,
  `events`, `console`, `exec`), plus `hvkit call <op> [json]` for any operation (as hyperward-rs does, **read**). Argument schemas are
  part of the operation table (5.3) so commands can be generated and checked, which hyperward-rs deliberately could not (row
  `conf.argschema`, D4 there).
- Both are Windows-only today because the broker is (WHP is a Windows host API and the pipe is a named pipe). A non-Windows client of
  a remote broker is out of scope.

### 3.3 Win32 confinement: `hvkit-sys`

The supervisor needs Win32 that safe Rust and `std` do not offer: a named-pipe server with an explicit DACL, identifying the caller
(impersonation or the pipe's client token), job objects (kill-on-close), restricted tokens and creating a child under one (O2; **unconfirmed**: that these suffice for WHP is the H7 question),
and later a service-control handler. **O7 (decided, `control-plane-design.md` section 13; read there, the rule's wording in `AGENTS.md` is that only `hvmkit-sys` may hold `unsafe`):** no new `unsafe` in `hvmkit-sys`; the client-facing pipe belongs to the
supervisor side. So hypervkit gets its own crate `hvkit-sys`, with the same discipline as `hvmkit-sys`: the **only** crate that
may hold `unsafe`, a workspace lint forbidding it elsewhere, a narrow safe API, and tests that need no partition (a dummy child
process, not a VM). Dependency cost: a bindings crate (`windows-sys` or `windows`, **unconfirmed** which is smaller to build) or
hand-written `extern` declarations (more `unsafe`, no dependency). Whether hypervkit's own `unsafe` is acceptable at all is Q4.

## 4. One worker process per VM

D6, restated for the supervisor: one `hvkit-worker` process owns one WHP partition. The standing 0xc0370008 failure of two
partitions in one process (`AGENTS.md`) is thereby not a problem the supervisor has.

- **Spawn:** the supervisor creates the child inside a job object with kill-on-close, under the restricted token of O2 (both assumed to be enough: **unconfirmed**, as O2 itself says), with stdin
  and stdout as anonymous pipes (O6), stderr to a bounded capture that becomes a log record. Command line carries only the instance
  id; the definition and the per-instance token arrive as the first frames on stdin (never argv, never environment, never a file,
  per `control-plane-design.md` 5.3).
- **Which rights WHP needs is unconfirmed** (O2 says so); stage H7 must find out with the owner present, and the answer may
  change which token the worker gets.
- **Stop paths, in order:** (1) graceful: the shutdown IC request (`ShutdownControl::request`; **checked** at `controls.rs:13` on 2026-12-21), wait for the caller's bound
  (default 30 s, O5); (2) `Stop{Force}` through the new stop handle (7.2), which ends the run as a named ending and releases the
  partition through `Drop`; (3) the supervisor terminates the process (job close). **Whether Windows reclaims a partition from a
  terminated process is unconfirmed** (`control-plane-design.md` section 7): a leak test belongs to H7.
- **EOF on the worker's stdin means the supervisor is gone:** the worker runs the graceful then forced path itself (O4: a worker
  stops when its supervisor stops). Closing a client or a viewer never stops a worker.
- **Heartbeat:** the worker emits a state event on every change and a heartbeat at a caller-set interval; the supervisor marks a
  silent worker `Failed` and terminates it. Intervals are the host's choice with a counter.
- **Resource limits** on a start (CPUs, memory, VM count) are applied from the `launch` grant (O1) before spawn; the worker
  additionally enforces the existing validated ranges (`MIN_CPUS`..`MAX_CPUS`, `MIN_MEM_MIB`..`MAX_MEM_MIB`, and the documented
  4076 and 3072 MiB refusals, reused through `cli::parse`, not restated). **The approved partition envelope** (one at a time,
  256 MiB, at most 2 vCPUs, 60 s, no disk, no external network) applies to every real run of this effort; a supervisor that starts
  two workers is outside it and needs the owner's word.

## 5. The control protocols and the machine profile

There are **three** protocols. Keeping them apart is the main design decision of this section.

| # | Between | Transport | Format | Owner of the definition |
|---|---|---|---|---|
| P1 | client and broker | named pipe, owned by the supervisor (O7) | JSON lines | `hvkit-proto` (hypervkit) |
| P2 | supervisor and worker | the worker's stdin and stdout (O6) | length-framed channels (5.2) | `hvkit-proto` on top of `hvmkit-proto` (5.2); the wire messages are defined at H1, the L0 `Command` and `Event` types of 7.1 are created with the `Control` seam at H4 and an adapter maps the two |
| P3 | host and guest agent | virtio-vsock or hvsock, through `hvmkit-guestlink` | the existing frame protocol, version 1 or 2 | `hvmkit_guestlink::frame` today (10.2) |

### 5.1 The serialised machine profile

`docs/architecture-layering-2026-12-20.md` D3 deferred a text form "until a supervisor exists"; its reversal clause is met (D7
amended). A VM definition is **the profile plus the run inputs** (kernel, initrd, command line, CPUs, RAM, timeout, disks, which
the note's section 5 says live outside `VmConfig`).

- **Where the type and parser live.** In the low crate that M4 extracts for the profile and the L0 traits (D2 reversal, met at M4),
  so that the worker and the supervisor parse one definition with one parser, and the supervisor can validate a definition on a
  machine with no WHP (L3 is pure, rule 4). The supervisor must not depend on `hvmkit-monitor`, which holds the monitor and, through
  `hvmkit-sys`, the WHP bindings. This is the strongest argument for the low crate and for K1 over K2 (section 6). Until M4 the
  supervisor cannot be built against a stable profile type, so the plan orders it so (9).
- **What it contains.** The slots of the note's section 5 (name, boot, platform, interface, devices, limits) plus the run inputs. A
  built-in name (`linux`, `multiboot-pc`, `windows-hyperv`, `windows-pc`) with an override list is the common form; the
  profile as full data is the stored form. A definition that selects `windows-*` today is refused by `validate` with its blocker
  (W11), which is correct: the supervisor lists it and cannot start it.
- **What it never contains.** Secrets, tokens, guest credentials. **Paths are references, not capabilities:** a disk or kernel
  path in a definition passes the existing path policy (a network or device path is refused naming the flag, before any file system
  call; `AGENTS.md`), and a caller that may edit definitions does not thereby get to read arbitrary files, because the supervisor
  validates paths against an allow-root list in its own policy (Q10).
- **Format and parser.** Options, with their cost:

| Option | Cost | Note |
|---|---|---|
| J1. A small hand-written parser for a JSON subset, bounded (depth, length, member count, string length, duplicate keys refused, unknown members refused) | no dependency; a parser to write, fuzz and own; about the size of the codecs the repository already hand-writes | the repository's habit; **recommended default** |
| J2. The sibling bounded strict JSON project (`jsonkit`, a session of the linked family) | a path or git dependency on an unreviewed sibling | **not checked here**; would make J1 unnecessary if its bounds fit; the `AGENTS.md` rule is "do not add a dependency without saying why" |
| J3. `serde` and `serde_json` (or a TOML crate) | the largest, best-tested option; a macro dependency tree; default behaviour is not bounded, so bounds are a wrapper reader | the usual choice; **unconfirmed** transitive size, measure with `cargo tree` in a scratch workspace |

  The same parser serves P1 and P2's control payload, so the choice is made once (Q5). JSON is used because both hyperward's
  protocol and the existing notes are JSON; a custom binary form is not proposed.
- **A hostile-input suite is its own step before the protocol sends a profile** (D3, 9 H2): a line over the cap, deep nesting,
  duplicate and unknown members, wrong types, huge numbers, invalid UTF-8, a truncated line, and a seeded fuzz round in the house
  style (`docs/fuzz-coverage-2026-12-20.md`).

### 5.2 P2: supervisor and worker

stdin and stdout are one stream each, and O6 fixed them as the control channel, but `control-plane-design.md` 9.1 also requires
that console data not delay control replies. Rust's `std` offers no portable, safe way to hand a child extra handles
(**unconfirmed**: the Windows extension for explicit handle inheritance is, to my knowledge, unstable or `unsafe`), so a second pipe
pair would mean `unsafe` in `hvkit-sys` and a handle-passing convention. The proposal keeps O6 and meets the requirement another
way: **frames with a channel id on the one pipe pair**, like the guest frame protocol.

**Two deliberate departures. O6 said "stdin and stdout", not multiplexing; the owner then decided the multiplexing (2026-12-21, in chat, relayed to me by another session: "Leave it multiplexed over one pipe"), which settles both. This authorises no code, repository or partition run:** (1) channel multiplexing on the one pair is a **new choice inside O6**, not what O6 said; (2) `control-plane-design.md` 9.1 sketched P2 as NDJSON with the console as a separate stream, and its section 5.2 wanted a separate pipe pair or a second stdio pair; framed channels replace both. The reason is the head-of-line rule and the lack of a safe handle-passing facility in `std` (unconfirmed, above). If the owner prefers the control-plane note's shape, the alternative is NDJSON on stdio plus a second inherited pipe pair, which costs `unsafe` in `hvkit-sys`.

**`hvmkit-proto` already exists** (per the layering note and a 2026-12-21 check: bounded NDJSON, a worker state machine with `State` and `Ending`, a fake worker, `Op::Stop(StopMode)` in `message.rs`; **I did not read it**). Default: `hvkit-proto` **reuses and extends** it (depends on it by path, adds the P1 operation table, the P2 channel framing and the policy types) and does not replace it, **unless** reading it at the start of H1 shows its bounds or message set do not fit; the decision is made then and recorded. This sits beside O9, which gave hypervkit the protocol: `hvmkit-proto` is the worker-side message crate that stays in hvmkit, and what hypervkit owns is the supervisor-facing definition built on it. That reconciliation is mine and the owner has not answered it.

```
frame:  u32 length (of everything after it, little-endian)  |  u8 channel  |  payload      length cap = the control-line cap (64 KiB)
channel 0  control:   one UTF-8 JSON object per frame            (requests, replies, events)
channel 1  console out (worker to supervisor)   raw bytes, chunked
channel 2  console in  (supervisor to worker)   raw bytes
channel 3  display     reserved; announced in hello.channels; nothing exists to feed it
channel 4  input       reserved
```

- **No head-of-line blocking:** the worker's writer takes frames from per-channel bounded queues and always drains channel 0
  first, one frame at a time; a console chunk is small (at most one fixed unit, the host's choice), so a control reply waits at most
  one console chunk. A supervisor that does not read stops the pipe, which stops the writer thread, never the monitor: the console
  queue is bounded (the 1 MiB scrollback of O5), drops oldest or newest with a count, and `console_dropped` is reported in `stats`
  like `serial_dropped` today (7.4).
- **Negotiation:** the worker speaks first with `hello` (`proto`, `build`, `caps`, `channels`), the supervisor answers with the
  chosen version and the per-instance token, then sends `start` with the definition. A mismatch, a bad token or a malformed first
  frame closes the pipe. Capabilities, not version numbers, say what a build supports (`control-plane-design.md` 9.1).
- **Messages** are the section 9.2 sketch of `control-plane-design.md` restated as the `Command` and `Event` types of 7.1:
  `start`, `stop {graceful|force, grace_ms}`, `pause`, `resume`, `stats`, `console_attach` (supervisor side only: the worker always
  taps and the supervisor decides who watches), `kvp_get`, `kvp_enumerate`, `probe_report`, `balloon_target`, and events `state`,
  `stats`, `ended`. **No field name is final** (the document it comes from says so too).
- **Supervisor fan-out:** the supervisor keeps the scrollback ring and the viewer list (4 viewers per worker, 256 KiB queue per
  viewer, O5); a viewer is a client of P1 that sends `console_attach`. A viewer that does not read is dropped with a count, never
  allowed to stall the worker (`control-plane-design.md` 9.3).

### 5.3 P1: clients and the broker, and the one operation table

- **Format:** JSON lines over a named pipe, unknown members refused, `protocol_version` separate from every other version number.
  **Request cap: 64 KiB measured in bytes (O5).** Unit note: hyperward counts 64 K UTF-16 code units (C# `MaxRequestChars`) and its
  Rust client's reply cap is 64 MiB (**checked**); hypervkit states bytes, so a request that fits hyperward's limit can exceed ours.
- **hyperward's real wire shapes (checked 2026-12-21, from `docs/policy.md`, `Models.cs`, `BrokerTransport.cs`).** The admin pipe
  takes `{"op":"approve"|"deny","id"}`; a second read found `id` read only there and did **not** positively confirm that the main pipe
  has no request `id` (treated as: it sends none). Request `{"op", "vm"?, "action"?, "name"?, ...}` is a **subset**: the main pipe also reads
  `request`, `checkpoint` and `expect_state`; reply `{"ok":true,
  "result":...}` or `{"ok":false,"code":N,"error":"..."}`; a held request adds `approval_id` and `summary` with code 11.
  `ErrorCode`: Ok 0, InvalidArgument 1, NotFound 2, PolicyDenied 3, AccessDenied 4, BackendFailure 5, NotImplemented 6, Timeout 7,
  Disconnected 8, InvalidState 9, AlreadyExists 10, ApprovalRequired 11 (and `Internal` 99, which this document does not adopt). `create_vm` body: `Name`, `Generation` (2), `MemoryMb`
  (2048), `ProcessorCount` (2), optional further settings members; unknown members refused. `VmPatch`: `MemoryMb`,
  `Processors` and further hardware-setting members (names in hyperward's `Models.cs`). Guest
  operations: `guest_open(vm, timeout_ms)` returns a session; `guest_start(session, argv, cwd?, pty{cols,rows}?)` a channel;
  `guest_read(session, channel, timeout_ms)`; `guest_write` takes base64 data in chunks; `guest_resize(cols, rows)`. `subscribe`:
  the first reply carries `poll_ms`, `queue` and a `vms` snapshot, then `{"event":"vm",...}` lines, then
  `{"event":"closed","reason"}`. The earlier text of this section ("requests carry `id`, replies echo it") is **not what hyperward's main pipe does, as far as read**.
- **Deliberate deviation: an optional request `id`**, echoed in the reply when present and ignored when absent, so a client that
  pipelines requests can match replies, while a hyperward client that sends none works unchanged. Without it, replies are matched
  by order on a connection, as hyperward does. **Error codes are hyperward's numbers** (above); new hypervkit failures reuse the
  nearest code and add a text, and no number is added without a table row.
- **State mapping for `expect_state`.** hyperward accepts `Running`, `Off`, `Saved`, `Paused`, `Transitioning`. hypervkit's finer
  states map: `Starting` and `Stopping` collapse to `Transitioning`; `Failed` maps to `Off` (and the detail is in `status`); `Saved`
  has no meaning here (no snapshot) and is refused `INVALID_ARGUMENT`. `expect_state` is accepted by an operation exactly when
  `OPS` says so, as hyperward's catalogue does.
- **Policy file (checked, `docs/policy.md`).** Top-level `audit_file`, `approval_ttl_seconds`, `max_subscriptions_per_caller`,
  `copy_paths`, `vhdkit_cli`; `callers:[{sid, tiers, vms, limits, paths, switches, approval, trust_existing_disks}]`; several
  matching entries **intersect**; an entry with no `tiers` means `read` only (no literal "default tier" line was found); the audit is JSONL with a `started` record written first, and the
  operation is **refused with `BACKEND_FAILURE` if that record cannot be written**. hypervkit keeps these rules (the last matches the audit-failure test
  of H3) and adds the `launch` and `console` grants of section 8; the fields tied to Hyper-V (`switches`, `copy_paths`,
  `vhdkit_cli`, `trust_existing_disks`) are dropped or renamed.
- **One table.** A single `OPS` table in `hvkit-proto` is the source of truth, as `OpCatalog.All` is for hyperward: `op`, `tier`
  (plus the extra grant, section 8), `names_vm`, `status` (`verified`, `written`, `not_implemented`), `unimplemented` features,
  `expect_state`, `streams`, **and an argument schema** (names, types, bounds) so the CLI, the validator and the documentation are
  generated from it. A test compares the table with the broker's dispatch and with the parity table of section 2 (9, H1). `status`
  becomes `verified` only after a real-host record (the hyperward rule, kept).
- **Compatibility option (Q3):** keep the operation names, the envelope and the `expect_state` and `streams` semantics for the
  operations that mean the same thing (`list_vms`, `vm_power`, `subscribe`, `get_vm_settings`, `guest_*`, `capabilities`, `whoami`,
  `audit_tail`; field shapes now checked above), so hyperward's Python binding, MCP server and hyperward-rs's `hyperward-client` could talk to either broker. The
  cost is that hyperward's request shapes constrain ours, and they were not read here. Default: **compatible envelope and shared
  names, own protocol version number, and an explicit `backend` field in `capabilities`**; reconsidered when the shapes are read.
- **Console and display are not on P1.** A viewer opens its own pipe connection and issues `console_attach`; after the reply the
  connection carries raw console bytes in both directions (kept off the JSON path for the same head-of-line reason as P2).
- **Errors** reuse hyperward's `ErrorCode` names where they exist (`INVALID_STATE`, `POLICY_DENIED`, `NOT_IMPLEMENTED`;
  **read** from `control-plane-design.md` 9.2).

### 5.4 The definition store

A directory owned by the service account, outside any repository, with an ACL naming the service account only; one file per
definition plus an index; atomic replace on write; a bounded count and size. Path and format are Q10; the default is "a directory
under the service's data folder, created at install by the owner, never inside a repository". Secrets are not stored.

## 6. Repository options

`windows.md` 7.12 gave K1, K2 and K3; K1 is recommended; D9 deferred the choice until the supervisor design is accepted. This
section sharpens K1 against what sections 5 and 7 found.

| Option | What it is | For | Against |
|---|---|---|---|
| **K1. `hypervkit` above, `hvmkit` below (recommended)** | New repository, Cargo workspace: `hvkit-proto`, `hvkit-sys`, `hvkit-supervisor`, `hvkit-broker`, `hvkit-service`, `hvkit-worker` (binary), `hvkit-client`, `hvkit-cli`, later `hvkit-gui`, `hvkit-viewer`, `agents/`. Depends on `hvmkit-*` by path or git. hvmkit keeps its gates, its invariants and "never push" | zero churn in hvmkit beyond the seams of 7; dependency direction is a repository boundary (hypervkit to hvmkit, never back); the control plane's security rules do not live under the research-prototype rules; `hvmkit` stays an embeddable VMM (U-6) | version skew between two repositories with one maintainer; the profile type must sit **below** both (7.3), so hvmkit must first extract the low crate (M4) |
| K2. hvmkit becomes the umbrella | `control`, `agents`, `cli` members in hvmkit's workspace | one set of gates; no skew | the control plane inherits "never push", "research prototype", the 15-crate gate time and the VMM invariants; the all-Rust replacement is a product shape, hvmkit's README says it is not one |
| K3. several repositories by layer | `machine`, `control`, `agents`, targets | hard boundaries | skew multiplied; AGENTS.md multiplied; premature |

**Refinement of K1 (new in this document).** The worker binary `hvkit-worker` lives in **hypervkit**, not in hvmkit: it is
`hvmkit-monitor` plus the stdio adapter for the `Control` seam. That keeps every control-plane byte out of hvmkit (L0 to L2 never
depend on L5 holds as a repository fact) and leaves `hvmkit run` byte-for-byte what it is. The price is that `cli::parse`'s
validation and the file-opening steps now in `main.rs` must be reachable as library calls (the gap M3 already names); hypervkit
must not reimplement a second copy of the validation rules (the M0 note records that the CLI holds the rules a second time
already).

**New repository rules it needs** (a new repository is a normal move here, `AGENTS.md` of the workspace root): its own
`AGENTS.md` carrying the partition invariant (no partition, VM or Hyper-V script without the owner's word; the approved
envelope), no-AI-attribution commits with the noreply identity, stage named paths, never push, no secrets and no guest
binaries in the tree, and the gates (`cargo fmt --check`, `clippy -D warnings`, `test`, `doc`, MSRV). **No repository is created
by this document** (the instruction forbids it); crates.io names are not checked here.

## 7. What must change in hvmkit

All of this is design. hvmkit's own documents govern: layering steps M1 to M3 precede any of it (D7 amended: "M1 to M3, then a pure
protocol crate against a fake worker, then `serve` against a fake VM, then one real partition with the owner's word"). Every item
below is **opt-in and leaves the default untouched**; the Linux golden pins (`linux_golden.rs`, `linux_golden_cli.rs`) and the M0
oracle pass unedited.

### 7.1 The `Control` seam (the sixth seam, L0)

(Status checked 2026-12-21: no such trait exists; see 7.2.) **Built 2026-12-22 as stage H4 on branch `claude/h4-control-seam-400149`** (`hvmkit-monitor/src/vm/seam.rs`, `ROADMAP.md` row `hypervkit.h4.control-seam`): `Vm::control` returns a `ControlHandle`; commands are `Stop{Graceful|Force}`, `Pause`, `Resume`, `ConsoleInput`, `BalloonTarget` and `QueryStats` (`QueryKvp` and `QueryProbe` are not built); events are pulled with `drain`, there is no sink trait object. The seam's counters are in `ControlStats` and also in `RunReport::control` (one field, printed as a `control:` line only when a counter is non-zero; `linux_golden.rs` gained its one `@head-only` line for it, by the owner's word). Pause is unconfirmed against WHP.

A trait defined at L0 (a cold seam: trait objects allowed, D4), implemented by the embedder, never knowing the transport:

- **Commands in:** `Stop{Graceful{wait}|Force}`, `Pause`, `Resume`, `ConsoleInput(bytes)`, `BalloonTarget(pages)`, `QueryStats`,
  `QueryKvp`, `QueryProbe`.
- **Events out:** `State(..)`, `ConsoleOut{bytes, dropped_before}`, `Stats(snapshot)`, `Ended(summary)`.
- **How the monitor reaches it:** polled in `service()` and woken like `ConsoleInput::push` and `BalloonControl` already wake it
  (`vsock-hyperward.md` 2.4 describes the wake path: `mpsc::Sender<Request>` plus a mutexed side queue, **read**); no new
  mechanism, no new thread in the monitor.
- **Not on the exit-loop hot path** (D4): the seam is read at wake and at housekeeping, never per exit. The cost measurement of
  D4 is still due before M4 and is not replaced by this.
- A **fake `Vm`** behind the same trait is the test double for H4, so the supervisor and the worker adapter are tested with no
  partition.

### 7.2 Forced stop, and a run with no deadline

- **Checked 2026-12-21: forced stop is partly present.** `SerialInput::stop_run()` (`vm/controls.rs:73`) sends
  `Finished(Ending::HostStopped)` (`run_report.rs:44`; `exit_code` maps it to `EXIT_OK`, `cli.rs:1822`), and the run loop cancels
  every vCPU (`run_loop.rs:139-144`, `hvmkit-sys/src/run.rs:631` and `:677`), so the cancel path exists. The ending is named
  **`HostStopped`**, not `Stopped` as the first version said. What is missing: it is tied to the legacy-IRQ COM1 path, and there is
  no graceful-with-wait variant (the supervisor must compose "shutdown IC request, bounded wait, then `HostStopped`"). The work is
  to expose the existing stop through the `Control` seam for every run, not to invent a new ending. `Vm::run` otherwise ends on
  deadline, power-off, halt or failure.
- **Checked: there is no `Control` trait.** `controls.rs` has four separate handles, `ShutdownControl` (:13), `ConsoleInput` (:30),
  `SerialInput` (:56) and `BalloonControl` (:90), each sending `Request::Wake(WakeReason::Input)`; there is no stop, pause or
  resume command, no query and no event out. `hvmkit-proto/src/worker.rs` has its own worker state machine (`enum State` :146 with `Idle`, `Stopping` and `Stopped` :155, and a separate `enum Ending` :85, verified by a second read) that is **not connected to `hvmkit-monitor`**: its relation to `hvkit-proto` (reuse it, or leave it and mirror it) is
  to be read before H1 starts. The seam of 7.1 is therefore a **new trait that unifies those four handles**.
- **A run with no deadline is a true gap (checked):** `Vm::run` takes a `Duration` (`handle.rs:567`), the CLI default is 60 s and the range 1 to 86400 (`cli.rs:47-55`), and `Duration::MAX` overflow is untested; the first change is a run with an optional deadline and a test for the overflow. A run without `--timeout-secs`: `serve` has no deadline by nature; O5 chose **no maximum lifetime** and a graceful-stop wait of
  30 s, so a worker without a supervisor stops only through O4's EOF rule. A caller-supplied `max_lifetime` stays optional (the relay
  already has an opt-in one, `HvSockRelayConfig::max_lifetime`).

### 7.3 The profile crate below `hvmkit-monitor` (M4's low crate)

For 5.1 and for the trait cycle of `windows.md` 7.13: one low crate holding the profile type, `validate`, the desugaring, the text
form and the L0 traits. **hypervkit depends on it; so does `hvmkit-monitor`.** `hvmkit-monitor` keeps its modules for the platform and
the interface. This is the one structural change K1 needs. D2's reversal clause says to extract a crate when a second assembly point appears, so the *trigger* has fired; **but the extraction is not settled by the layering note**: it leaves the low crate unresolved against its own rule 4 (L3 is pure, no dependency) and rule 5 (enums that write bytes stay with the wire format, so the profile cannot own `IcProfile`, `NetProfile` and the others and must name them). A low crate that holds the profile and names those enums needs either to depend on the crates that own them or to hold their spec types; which, is **not decided by this document or by the layering note**.

### 7.4 Pause, resume, streaming console, stats snapshot

| Item | Exists (per documents) | Missing | Unconfirmed |
|---|---|---|---|
| Pause and resume | **none (checked: true gap)** | a way to stop scheduling vCPUs and to hold the clocks sensibly (a guest whose time keeps moving while paused sees a jump on resume; W15 forbids handing it host time) | whether WHP has a partition-level suspend usable here; a monitor-level pause (hold the exit replies, cancel running vCPUs) is the only option read about |
| Streaming console | **partly present (checked):** `ConsoleFollow` (`follow.rs:35`, pumped at `run_loop.rs:148`, set through `VmConfig::follow`, used by `--follow`); bytes otherwise reach `RunReport` after `run` | it is **synchronous and a slow sink slows the guest**; it needs a bounded ring, a `console_dropped` counter and replay on attach with `dropped_before`, and the sink must be a queue the writer thread drains | whether the tap can sit behind the existing `ConsoleFollow` call site |
| Console input | `ConsoleInput::push` (:37) and `SerialInput::push` (:65) (checked) | nothing | none |
| Stats snapshot | **true gap (checked):** `Vm::report` (`handle.rs:489`) cannot be called mid-run because `run` holds `&mut self`; live KVP and probe data exist only in `RunReport` after the run | a snapshot taken at wake, without ending the run | whether it can be done without a lock on the hot path |
| Live KVP and probe report | codec and daemon initrd; `probe_report_text(&RunReport)` | live queries | whether the store is reachable during a run |
| Snapshot and save | none | later; `never` in section 2.3 | whether WHP state save is usable |

Every new cap (queue sizes, scrollback, event rate, heartbeat) is the host's choice with a counter that saturates and a test that
fails first (`AGENTS.md`).

### 7.5 Reaching a definition from a supervisor: the second assembly point

D2's other reversal clause (a supervisor that builds a `Vm` from a profile) is also met. Building from a definition is the worker
adapter's job (`hvkit-worker`), through the library entry points M3 creates (the steps now private to `main.rs`: file opening,
path policy, device wiring). hvmkit gains **no** supervisor-aware code.

### 7.6 Docs and records hvmkit owes

`ROADMAP.md` rows, `docs/layout.md` rows for the low crate and the seam, the D7, D8, D10 amendments the note already carries, and
this document's name in `docs/layout.md` or `README.md` once the owner accepts it. This pass edited none of them.

## 8. Policy, audit and approval

**Decided** (O1 to O3): starting a VM is **a separate grant outside the five tiers** (working name `launch`) with CPU, memory and
VM-count limits applied; forced kill of a worker is `destructive`; a worker runs as a restricted account or token in a job object.
**Proposed (not decided):**

| Grant | Operations |
|---|---|
| `read` | `list_vms`, `get_vm_settings`, `list_vm_disks`, `vm_stats`, `audit_tail`, `subscribe`, `definition_validate`, `worker_list` |
| `operate` | `vm_power` (graceful stop, later pause and resume) |
| `launch` (new, separate) | `vm_power{start}`, with the limits of the caller's entry applied (CPUs, memory, VM count) |
| `provision` | `create_vm`, `modify_vm` (definition edits; no partition) |
| `console` (new tier, O10) | `console_attach`, `console_detach`; read-only view of guest output |
| `guest-exec` | `console_write`, `guest_open`, `guest_start`, `guest_write`, later the input operations |
| `destructive` | `vm_kill`, `delete_vm` |

- **Why a `console` tier (O10 default: yes, before any stream is exposed).** hyperward's `read` is not VM-scoped and already
  exposes screens (`control-plane-design.md` 5.4, risk 7); making console output a `read` grant would widen a known exposure. The
  cost is a policy schema change in a repository that has no policy schema yet, so it costs nothing to start with.
- **Policy narrows, never widens; a VM scope limits the tiers above `read`** (hyperward's rules, kept). `read` scoped to a VM is
  an improvement hypervkit may make, because the table is new; hyperward's behaviour is a Q3 consideration for compatibility.
- **Audit:** an append-only durable file owned by the service account (never in a repository), one record per request and per
  decision: time, caller identity (SID or name), operation, VM id, grant used, result code, approval id. Guest-originated text and
  argument bodies are not logged verbatim; a record carries a bounded, cleaned form. The audit writer failing is a `deny` for
  state-changing operations (a policy test), not a log line.
- **Approval:** an operation the caller's entry marks `approve` is held and answered on the admin pipe (opened only by an elevated
  administrator and the service account); **a caller cannot approve its own request**. Approvals expire (a caller-set time, with a
  counter).
- **Per-worker token:** generated from the OS CSPRNG at spawn, delivered on stdin, kept in supervisor memory, never stored, never
  guest-visible. It is a second factor behind the pipe ACL, not a replacement.
- **Loopback relay:** `hvmkit-guestlink` binds `127.0.0.1` only and its port has **no access control** (finding F2 of
  `docs/security-review-2026-12-20.md`, **open**; `AGENTS.md`). The control plane must not reuse that port style, and an
  agent session is reachable only through a broker `guest_*` operation: the relay port is an in-process detail of the worker, not a
  network service. Whether the relay is even needed once the supervisor owns the carrier (a `GuestLink` trait served over P2 as a
  fourth channel, instead of a loopback TCP port) is a design option that removes F2 for this use: **recommended**, because it
  keeps the guest-facing bytes inside two pipes with ACLs; it adds a `guest` channel (id 5) to P2. Q7.

## 9. Staged plan with tests

Each stage ends with the gates (`cargo fmt --check`, `clippy -D warnings`, `test`, `doc`, and `+1.85 check` on a clean
`git archive` copy with a fresh target directory outside the repository), is its own commit, and starts no partition unless the
stage says so **and** the owner's word is given in chat in that session. A new test is broken once, watched to fail, then restored
(`AGENTS.md`).

| Stage | Where | Work | Tests that must exist | Done when |
|---|---|---|---|---|
| H0 | owner | Q1 to Q14 and O8 to O10 answered 2026-12-21 (defaults) | none | answers recorded in this document or `docs/plan.md` of the new repository |
| M1 to M3 | hvmkit | the layering steps already planned (profile as data, one validator, `--machine`, library entry points) | the M0 oracle, `linux_golden*` | as in `architecture-layering-2026-12-20.md` section 6 |
| M4a | hvmkit | the cost measurement of D4, recorded; then the **low crate** (profile, `validate`, L0 traits) | round trip default profile to `VmConfig`; layer-check test | recorded and green |
| H1 | hypervkit | `hvkit-proto`: frame codec for P2, JSON bounded parser, the `OPS` table with argument schemas, the parity table of section 2 as data | round trip of every message; a line over the cap; deep nesting; unknown and duplicate members; wrong version; bad token; truncated frames; seeded fuzz in the house style; **the parity test:** every one of the 53 hyperward operation names appears exactly once in the table as first, later or never (the list is a golden copied from `OpCatalog`, with its date); a golden `capabilities` | the parity test fails when an operation is added without a classification |
| H2 | hvmkit low crate | the bounded text form of a profile and the definition (5.1) | hostile-input suite for the profile parser; every M0 command line round-trips profile to text to profile; a text form edited by one byte is refused or changes exactly that field | the suite passes; a mutation of one default fails a test |
| H3 | hypervkit | policy engine, audit writer (in-memory sink), approval state machine, the supervisor's state machine and worker table, **all against a fake worker**; no OS | a table test of grant by operation by state by caller (every cell, including expect_state); the audit-write-failure denies; self-approval refused; single-instance rule; `launch` limits (CPU, memory, VM count); orphan detection with a fake process table | green with no Windows API call |
| H4 | hvmkit | the `Control` seam, the stop handle, the console tap with ring and counters, the stats snapshot, pause as designed, all against a **fake `Hypervisor`** (the `dispatch_tests` harness) | the default run receives exactly the calls it did (recording double); ring overflow counted; `dropped_before` right; a stop returns `Ending::Stopped` with the partition released through `Drop` (a counting fake); `linux_golden*` unedited; the report prints nothing new for a run that never uses them | no partition started |
| H5 (before H7, owner's order) | hypervkit | `hvkit-sys`: job object, restricted child, pipe server with DACL, caller identification | tests with a **dummy child process, not a VM**: kill-on-close works; the pipe refuses a second instance; a caller outside the ACL cannot connect (needs a second account: may be unprovable on the dev host, then labelled so); a leak test with no partition | `unsafe` is only in `hvkit-sys` (a lint and a text-level test) |
| H6 (before H7, owner's order) | hypervkit | `hvkit-service`, `hvkit-cli`, `hvkit-client` end to end over real pipes with a **fake worker binary** that speaks P2 | start, status, events, console attach with a slow reader, stop, kill, supervisor exit stops the worker (EOF rule), worker crash marks `Failed` | no partition; the CLI covers every "first" row except `guest_*` |
| H7 (after H5 and H6, owner's order) | both | **one real partition**, `hvkit-worker` on the Linux direct-boot guest, within the approved envelope; the first run of any of this | recorded in a dated run document in the style of `docs/partition-run-2026-12-20.md`: start, console stream, graceful stop, forced stop, stats, supervisor death, no leaked partition afterwards, which WHP rights the restricted token needed | **the owner's word in chat is required for this one partition, in that session, and the owner present**; the rows become `verified` only here. A virtual TPM is **in scope as a later feature**: not in the MVP, stage not yet chosen, an open item for the owner (12.2, Q15); nothing is designed for it here |
| H8 | hypervkit | Linux agent (10) and the host side of `guest_*` over `hvmkit-guestlink` | the host side against a fake carrier and the agent's logic against an in-process fake (frames, ownership, caps, stall rule, as `vsock-hyperward.md` 2.5 requires); a conformance test of the frame codec against `hvmkit_guestlink::frame` vectors | green with no guest |
| H9 | both | the Linux agent in a real guest over virtio-vsock (first run of `vsock-hyperward.md`'s design) | `guest_open`, `guest_start`, `guest_read`, `guest_kill` on a real partition | owner's word; recorded |
| H10 | hypervkit | viewer (console first) and then the display channel; GUI | section 11 | later |
| H11 | hypervkit | Windows agent | cannot run | blocked on a Windows guest (W11 and the Windows boot path) |

### 9.1 How these stages map onto the other notes, and where this order departs from them

My reading (the labels C1 to C4 were not in the text I read; I take them to be the layering note's order of 7.14: C1 a pure protocol crate against a fake worker, C2 `serve` against a fake VM, C3 one real partition, C4 the supervisor and command line):

| This document | Layering note | `control-plane-design.md` stages (section 10) |
|---|---|---|
| H0 | decisions D7 to D10 amended | stage 0 |
| M1 to M3 (hvmkit's own) | M1 to M3 | (precede stage 2) |
| M4a (low crate, D4 measurement) | the profile and trait part of M4 | none |
| H1 | C1 | stage 1 |
| H2 | **M3b** (bounded text form), placed after M3 and before M4 there | none |
| H3 | part of C4 (supervisor core against a fake), pulled forward | stage 4 (supervisor against the fake) |
| H4 | C2 (needs the `Control` seam) | stage 2 |
| H5, H6 | C4, pulled **before** C3 | stage 4 and part of 5, pulled before stage 3 |
| H7 | C3 (and the real run of stages 3 and 5) | stages 3 and 6 |
| H8, H9 | replaces the hyperward-side stages with the Rust agent | none |
| H10, H11 | later | stage 7 |

**Departures from the other notes (deliberate). Departure 1 is decided by the owner (2026-12-21, in chat, relayed to me by another session: "Supervisor and CLI first, before the real partition run"); departures 2 to 5 the owner left on their defaults (2026-12-21, in chat, relayed to me by another session: "Leave departures 2 to 5 on their defaults"), meaning the choices as stated below stand. This authorises no code, no repository and no partition run:**

1. **Supervisor and CLI (H5, H6) before the first real partition (H7). Decided by the owner, 2026-12-21; the H7a alternative was not chosen.** The layering note (C3 before C4) and the control-plane stages 1 to 4 put the real partition first. Reason for the reversal: a real partition run needs the owner's word each time; running `serve` alone and later the supervisor costs two runs and the first proves less. With H1 to H6 green against a fake worker, one run exercises worker, supervisor and CLI together. Cost: a fault at H7 may be in any of three components. The rejected alternative was an H7a (`hvkit-worker` driven by a minimal harness, one run) before H5 and H6, which would have realigned with the layering note at the cost of one more word. The decision authorises no partition run: H7 still needs the owner's word in chat, in that session.
2. **The worker binary lives in hypervkit (`hvkit-worker`), not as `serve` in hvmkit** (6). The control-plane note and the layering note put `serve` in hvmkit. Reason: L0 to L2 never depend on L5 holds as a repository fact. Cost: `hvmkit`'s CLI parsing and file-opening steps must be library calls first (M3).
3. **M3b is merged with H2, after M4a.** The layering note puts the text form after M3 and before M4 (as a profile inside `hvmkit-monitor`). Here it sits in the low crate, so the parser is written once. If the layering note's order is kept, the parser is written in `hvmkit-monitor::machine` and moves with the module at M4 as a mechanical move.
4. **M4's other steps are not scheduled here:** boot-from-the-profile, the `GuestInterface` seam and the `Platform` seam (three commits), and M5 to M7, are hvmkit's own schedule. H4 needs only the `Control` seam (7.1), not those seams; H7 needs M1 to M3 and M4a only.
5. **The L0 `Command` and `Event` types arrive with the seam (H4), not at H1.** H1 defines wire messages in `hvkit-proto`; the layering note's C2 needs M4's seam, and so does this document, at H4.

**Ordering rule:** nothing in H7 or later starts before H1 to H6 are green, because every protocol and policy fault found against a
real partition costs a partition run, and the approval for those is the scarce resource.

## 10. Guest agents

All Rust, built **for the guest and never linked into the VMM**; **no guest binary enters any tree** (`AGENTS.md` kept): sources
only, built artefacts outside, delivered into a guest image by a means the owner chooses (Q9: the VM disk image, a prepared
initrd, a read-only second disk, or the agent itself carried over the channel; all outside this document).

### 10.1 Linux agent (`hvkit-agent-linux`)

- Replaces hyperward's C agent (893 lines, per `vsock-hyperward.md`; **a document, the C source was not opened by me**). Same behaviour: listen on a vsock port with
  `VMADDR_CID_ANY`, accept only the host CID (and an extra allowed CID by option), say `Hello` first, serve `guest_*` sessions with
  argv start (frame protocol version 2), the lossless output rule with a soft cap and a stall timeout that closes and kills
  children (hyperward's values: 1 MiB and 30 s, per `vsock-hyperward.md` 2.5, **not the C source**; hypervkit may keep them, they are the agent's choices).
- It needs `socket(AF_VSOCK)`, `fork` or `posix_spawn`, pipes and a pty: that is **`unsafe` or a crate** in the agent
  (`libc`, `rustix` or a vsock crate; **unconfirmed** which fits, none read). Whether the agent workspace may hold `unsafe`
  confined to one module is Q4.
- It is static (musl target), small, with no runtime dependency; a dependency count and size are to be measured, not claimed.
- The rewrite of a working C agent is read as "yes, for uniformity" (`windows.md` 7.15 asks to be corrected if not): the C agent
  needs no change over virtio-vsock (inferred, **never run**), so the rewrite buys one language and one test suite, not a fix.

### 10.2 The frame protocol

`u32 length | u8 type | u32 channel | payload`, payload at most 1 MiB, `Hello {agent, version, os}` from the agent, versions 1 and 2
(**read**, `architecture.md` and `vsock-hyperward.md` 1.1). It exists in Rust as `hvmkit_guestlink::frame`; **checked:** that file matches the frame layout (length is 5 plus payload, payload cap 1 MiB, `FrameReader` `MAX_BUFFERED` 2 x (9 + 1 MiB), std only) but has **no `Hello` or version handling**, so "versions 1 and 2" comes from hyperward's documents only and the agent crate owns the hello. That crate depends on `hvmkit-virtio` and `hvmkit-vmbus`, which confirms option (a) below. The agent must not
depend on `hvmkit-guestlink`, which pulls `hvmkit-virtio` and `hvmkit-vmbus` into a guest binary. Options: (a) a tiny
`hvkit-frame` crate in hypervkit with its own tests and a conformance test against the host codec's vectors (**recommended**: no
hvmkit change); (b) hvmkit extracts `frame` into a dependency-free crate that both use (a change to hvmkit's layout, no
duplicate); (c) vendoring. Q11.

### 10.3 Windows agent (`hvkit-agent-windows`) — cannot be tried

hyperward's Windows agent is C# NativeAOT, runs as SYSTEM, listens on `AF_HYPERV` bound to `HV_GUID_PARENT` and runs processes
under ConPTY (per `vsock-hyperward.md` 1.1 and `architecture.md`, **documents only; the C# source was not opened by me**). A Rust version needs Win32 for the socket (an `AF_HYPERV` raw socket and `SOCKADDR_HV`), ConPTY and a
service wrapper: all `unsafe` or a bindings crate. **Reaching it needs a hypervisor-socket offer from hvmkit's VMBus**, which
`docs/vmbus-observed.md` records as not provided (it offers IC channels, not hvsock service offers; `vsock-hyperward.md`,
**read**), plus a booting Windows guest. So this agent is design only until both exist (H11). It is not a stage hypervkit can
finish.

### 10.4 What the agents never do

No guest credentials; no outbound connection to the host in the first design (hyperward's agents listen, `vsock-hyperward.md` 1.2);
no network service in the guest; the agent is full control of one guest, which is why `guest-exec` is its own grant (**read**).

## 11. GUI toolkit options, and the viewer

A GUI is a **pure broker client** (hyperward's own rule, kept): it references `hvkit-client` and nothing else, so no toolkit
dependency can reach the broker, the worker or the agents. A viewer is a client as well (it opens its own pipe connection,
5.3). The VMM invariants do not apply to GUI code, but "no `unsafe` outside the sys crate" does if the GUI is kept in this
workspace; toolkits hold their own `unsafe` in dependencies, which is outside hypervkit's lint table.

| Option | What it is | Dependency cost | For | Against |
|---|---|---|---|---|
| T0. No GUI: CLI plus a terminal console view | `hvkit console <vm>` in the terminal; optionally a text UI crate (ratatui class) | small to moderate (**not measured**) | finishes the first set with no toolkit; accessible by construction; no `unsafe` | no framebuffer; not "a GUI" |
| T1. `egui` with `eframe` | immediate-mode, pure Rust, wgpu or glow backend | large transitive tree (**unconfirmed**: dozens to a few hundred crates; measure with `cargo tree`) | quick; works as a framebuffer viewer; hyperward-rs already built a spike (`fb810f5`, removed 2026-12-06, in git history) | the spike found AccessKit's Windows adapter offers **no UI Automation table pattern** (**read**: `hyperward-rs/PLAN.md`): a data grid of VMs is not accessible to screen readers; GPU dependency for a utility |
| T2. `iced` | retained-ish Elm style, wgpu | large (**unconfirmed**) | clean model; async friendly | accessibility story is weaker still (**unconfirmed**); big build |
| T3. `slint` | its own markup language, several backends | moderate to large (**unconfirmed**) | native-looking widgets; a design tool | a second language to maintain; its licence terms (**unconfirmed**, to be read before use) |
| T4. Direct Win32 through a bindings crate (or `winsafe`-style wrappers) | native controls (list view, tree view) via the Windows API | one bindings crate; code size is ours | native accessibility (list-view gives UI Automation tables for free); no GPU; Windows-only matches the host | the most `unsafe`, the most code, Windows-only forever; needs its own confinement crate |
| T5. A web UI served on loopback | HTML front end, a local server | a server stack | cheap to build | **rejected**: a local web server with no ACL is exactly the relay weakness (F2) |

**Recommendation:** T0 first (CLI, terminal console), then decide the GUI **by a measured spike** (the owner picks the toolkit
after seeing, for T1, T3 and T4: `cargo tree` crate count, a clean release build time, binary size, and whether the VM list is
exposed as a table to a screen reader). The measurement is a task, not a claim. If accessibility of the VM table matters to the
owner, T4 is the only option here that gets it without work (**unconfirmed**; tested nowhere here). Default for Q6: **T0, no GUI
toolkit chosen**.

**Viewer.** Two parts, built in this order: (1) a **console viewer**: attach to the console stream, scrollback with
`dropped_before`, input through `console_write`, detach without stopping the VM (O4) — pure `std`, no toolkit, and the same code
serves `hvkit console`; (2) a **display viewer**: a window showing the framebuffer snapshot and later a stream, with keyboard and
pointer input through the input channel. Today `hvmkit-viewer` exists and is **excluded from the workspace** (`AGENTS.md`); what it
uses is not read here. The display viewer is blocked on the display and input channels (5.2) and on a guest that has a display
(Linux `--framebuffer` exists; Windows synthetic video has no flag and no run). Toolkit follows Q6.

## 12. Owner questions

Defaults are the safe ones: nothing is built, nothing starts, nothing is downloaded or pushed. O1 to O10 are now all decided (O8 to O10 on 2026-12-21, by taking the defaults). Q1 to Q14 were answered on 2026-12-21 by taking the defaults (12.2).

### 12.1 The control-plane questions O1 to O10

| # | Question | State | Safe default |
|---|---|---|---|
| O1 | Which grant lets a caller start a VM; do hyperward's limits apply? | **decided** (`control-plane-design.md` section 13): a separate grant outside the five tiers, with CPU, memory and VM-count limits | `launch`, limits applied; its limit values are Q12 |
| O2 | Which account runs a worker? | **decided**: restricted account or token inside a job object; which rights WHP needs is unconfirmed and needs a test | H7 finds out |
| O3 | Tier of a forced kill | **decided**: `destructive` | `vm_kill` is `destructive` |
| O4 | Worker survives supervisor and clients? | **decided**: stops when the supervisor stops; closing a client or viewer leaves it running | EOF on stdin stops it |
| O5 | Bounds | **decided** (proposed values, not measured): 64 KiB per control line, 4 viewers per worker, 1 MiB console scrollback, 256 KiB queue per viewer, 100 events a second, 30 s graceful wait, no maximum lifetime | as decided |
| O6 | Control transport | **decided**: the worker's stdin and stdout, held by the supervisor | framed channels on those two pipes (5.2); **the multiplexing was a new choice inside O6, since decided by the owner 2026-12-21 ("Leave it multiplexed over one pipe", relayed)** |
| O7 | `unsafe` for named pipes in `hvmkit-sys`? | **decided**: no; a client-facing pipe belongs to the supervisor side | `hvkit-sys` (Q4) |
| O8 | Where does the supervisor live? | **decided 2026-12-21** (owner in chat: "answer O8 to O10 with the defaults") | **a separate Rust service that is also the broker** (one process, two crates). **This reinterprets the question:** it asked "inside `hyperward-broker` or a separate service the broker talks to"; with the broker replaced, I read it as "one service or two" and answered one. With hyperward's C# broker not in the picture, "inside hyperward-broker" has no meaning; a second service that the broker talks to adds a second privileged process and a second pipe for no gain |
| O9 | Which repository holds the integration; who owns the protocol? | **decided 2026-12-21** (same answer) | **hypervkit (K1), owning P1 and P2**; hvmkit owns only the L0 `Command` and `Event` types; P3 stays with `hvmkit-guestlink::frame` |
| O10 | A `console` tier before a console stream is exposed? | **decided 2026-12-21** (same answer) | **yes**: no console stream is exposed to any client until the tier exists; until then only the worker-to-supervisor stream exists, and clients see none |

### 12.2 Questions this document adds

**Decided 2026-12-21 (owner in chat, "Answer Q1 to Q14 with the defaults"): every Q1 to Q14 takes the default in its row.** This authorises no code, no repository creation (Q1's default is "not created until the owner says so"), no dependency, no GUI toolkit and no partition run; each default is itself a deferral.

| # | Question | Safe default |
|---|---|---|
| Q1 | Repository: K1, K2 or K3, and its name (`hypervkit`, other); create it when? | K1; the name is the working name; **not created** until the owner says so, after M1 to M3 and the accepted design |
| Q2 | Is hyperward retired for Hyper-V-hosted VMs, or left alone beside hypervkit? | left alone; hypervkit manages hvmkit VMs only; no hyperward file is edited |
| Q3 | Wire compatibility with hyperward's broker protocol for the shared operations? | compatible envelope and shared names, own `protocol_version`; revisit after reading its request shapes |
| Q4 | May hypervkit hold `unsafe`, in a sys crate only (`hvkit-sys`), and may the agents hold it in one module each? | yes in a sys crate, confined and tested; **no** `unsafe` anywhere else; the agents are the second question, default no `unsafe` outside one named module per agent |
| Q5 | JSON parser and client runtime: J1, J2 or J3; blocking threads or an async runtime | J1 (hand-written bounded parser), blocking threads, **no dependency chosen** until the owner decides; each dependency is justified in its commit message |
| Q6 | GUI toolkit | T0 now; a measured spike decides T1, T3 or T4 later |
| Q7 | Does the loopback relay stay a loopback TCP port, or become a `guest` channel on P2 (F2)? | the channel; the TCP relay stays library-only for tests |
| Q8 | Is hvmkit's `Control` seam named and shaped by this document, or by the layering note's owner? | the note's owner decides; this document only states the need |
| Q9 | How does an agent reach a guest (image, initrd, extra read-only disk, carried over the channel)? | none; no guest image is built; the agent is tested against fakes |
| Q10 | Where do definitions live; may a definition name any file; may it delete a disk with the VM? | a directory under the service's data folder, created by the owner; paths only under an allow-root list in the caller's policy; deleting a definition never deletes a disk file |
| Q11 | The frame codec for the agents: own `hvkit-frame`, or hvmkit extracts one | own crate with a conformance test; no hvmkit change |
| Q12 | The `launch` limits: CPUs, memory, VM count | the approved envelope (2 vCPUs, 256 MiB, one VM); a caller needs a separate grant for more, and the owner's word for any real run |
| Q13 | Install form: console process, or a Windows service | console process; registering a service is persistent system configuration and needs the owner |
| Q14 | May the first stage-H7 run also use `--legacy-irq` guests, or only the Linux direct boot? | Linux direct boot only |
| Q15 | A virtual TPM capability: in scope as a later feature, not in the MVP, stage not yet chosen | open item for the owner; nothing designed or scheduled |

Inherited and unchanged by this document: W11 to W15, B-Q1 to B-Q11, finding F2 (access control on the loopback relay), whether
two partitions need two processes (D6 answers it for hypervkit), the `primarysource` MCP restart, the symbol-server authorisation,
the approval to push, and the partition-run approvals.

## 13. Unconfirmed and not read

- hyperward beyond what the 2026-12-21 checks reported: `GuestSessionTable`, `JobObject`/`ConfinedChild` reuse. The request and reply fields, `PowerAction` values and policy file are now **checked** (5.3) and are no longer unconfirmed; the reporter's line references were not re-opened by me.
- Everything about hvmkit's code beyond the documents: whether `vm/controls.rs`, `handle.rs` and the monitor still match the dates
  quoted; where a console tap attaches; whether `Vm::report` can run during `run`; whether the WHP cancel-run call is wrapped.
- Whether WHP supports partition suspend; whether Windows reclaims a partition of a terminated process; which rights WHP needs.
- Whether `std` can pass extra handles to a child safely on Windows; whether first-instance named-pipe semantics are reachable
  from safe Rust.
- Dependency sizes of every GUI toolkit, bindings crate and JSON option (`cargo tree` in a scratch workspace, a task).
- The crates.io availability of any hypervkit crate name.
- The licence of any toolkit.
- That a Rust agent can reach the CID check and the pty behaviour the C agent has; that virtio-vsock carries the frame protocol at
  all (`vsock-hyperward.md` records it as never run).
- The file counts: the 15 `hvmkit-*` crates and their layout are quoted from `AGENTS.md` and the layering note, not re-counted.

## 14. Risks and open design work

1. **The replacement is built on an unproven run path:** `run` has booted one WSL2 kernel with the owner's word; no Hurd or Windows
   guest has run. The control plane's first real test (H7) tests the worker and the VMM at once; a fault is hard to place. Mitigation:
   H1 to H6 with fakes first.
2. **Two `unsafe` surfaces now** (`hvmkit-sys`, `hvkit-sys`) plus guest agents; each must stay narrow and tested.
3. **The profile text form is a hostile-input parser at the centre of the system** (the supervisor accepts it from clients).
   Mitigation: H2 before any protocol sends one.
4. **Cross-worker networking is undesigned** (the switch is in one process): sections 2.2 and 2.3 list the switch and NIC
   operations as later for this reason. A design is needed before they move.
5. **Version skew** between hypervkit and hvmkit while M1 to M4 land under other agents' edits: the plan orders hvmkit's steps
   first and depends on the low crate, not on `hvmkit-monitor`'s internals.
6. **A console stream exposed too early** (risk 7 of the control-plane note): the `console` tier is a precondition (O10).
7. **Scope drift:** "all Rust" can read as "rewrite everything now". This document ranks 21 of 53 operations as first (13 of them
   usable after H7, the 8 `guest_*` after H9); the rest wait for devices that do not exist.
8. **A Windows guest is the reason hyperward matters,** and none boots. The Windows agent, enhanced console and Windows IC policy
   rows are design until it does; the replacement is, honestly, a Linux and Multiboot manager for the time being.

## 15. What this document did not do

- It changed no source, crate, flag, test, golden or document other than itself; it created no repository, started no partition,
  VM or script, downloaded nothing and pushed nothing.
- It did not answer O8 to O10 or Q1 to Q14 (the owner did, 2026-12-21, by taking the defaults), nor any inherited owner question (W11 to W15, B-Q1 to B-Q11, F2, push approval, partition runs).
- It did not re-measure any figure it quotes, and it did not read the hyperward code or the hvmkit code beyond the documents named
  in section 0.
- It proposes names (crates, grants, operations, channel ids) that are not final.
