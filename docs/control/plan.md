# Plan and decisions

Written 2026-12-21 with stage H1. Source of the design: `hvworker/docs/hypervkit-design.md` (hvworker commit da6b13c
when read). This file records what the owner decided, what each stage did, and what stage H1 left to its author.

## H0: the owner's answers (2026-12-20 to 2026-12-21, in chat)

A hyperward replacement is in scope; it is all Rust (no C# front ends, no C or C# guest agents). The repository
`D:\code\hypervkit` (K1) was created by the owner's word for H1 only. **No partition, VM or Hyper-V script is
authorised by any of this**; stage H7 needs the owner's word in chat, in that session, with the owner present.

**Order, decided:** supervisor and CLI (H5, H6) before the first real partition run (H7). Departures 2 to 5 of design
section 9.1 stand on their defaults: the worker binary lives here, M3b merges with H2, M4's other steps are not
scheduled here, the L0 `Command` and `Event` types arrive with the seam at H4.

| Q | Question | Answer (the default) |
|---|---|---|
| O1 | Which grant starts a VM | a separate grant `launch` outside the five tiers, with CPU, memory and VM-count limits |
| O2 | Which account runs a worker | a restricted account or token inside a job object; which rights WHP needs is **unconfirmed**, H7 finds out |
| O3 | Tier of a forced kill | `destructive` |
| O4 | Does a worker survive its supervisor | no: it stops when the supervisor stops; closing a client or viewer leaves it running |
| O5 | Bounds | 64 KiB per control line, 4 viewers per worker, 1 MiB console scrollback, 256 KiB queue per viewer, 100 events a second, 30 s graceful wait, no maximum lifetime |
| O6 | Control transport | the worker's stdin and stdout, held by the supervisor; framed channels on that one pipe pair (multiplexing decided: "leave it multiplexed over one pipe") |
| O7 | `unsafe` for pipes in `hvmkit-sys` | no; a client-facing pipe belongs to the supervisor side, in `hvkit-sys` |
| O8 | Where the supervisor lives | one Rust service that is also the broker (two crates, one binary) |
| O9 | Who owns the protocol | hypervkit owns P1 and P2; hvmkit owns only the L0 `Command` and `Event` types; P3 stays with `hvmkit_guestlink::frame` |
| O10 | A `console` tier before a console stream is exposed | yes |
| Q1 | Repository | K1 (`hypervkit` above `hvmkit`), the working name; created for H1 only |
| Q2 | Hyperward's fate | left alone; hypervkit manages hvmkit VMs only; no hyperward file is edited |
| Q3 | Wire compatibility with hyperward's broker | compatible envelope and shared names, own `protocol_version`; revisit after reading its request shapes |
| Q4 | `unsafe` | yes in a sys crate only (`hvkit-sys`), confined and tested; agents: none outside one named module each |
| Q5 | JSON parser and runtime | J1, a hand-written bounded parser, blocking threads, no dependency chosen; each dependency justified in its commit message |
| Q6 | GUI toolkit | T0 (no GUI toolkit chosen); a measured spike decides later |
| Q7 | The loopback relay | a `guest` channel (id 5) on P2; the TCP relay stays library-only for tests |
| Q8 | Who shapes the `Control` seam | the layering note's owner; the design only states the need |
| Q9 | How an agent reaches a guest | none; no guest image is built; agents are tested against fakes |
| Q10 | Definition store | a directory under the service's data folder, created by the owner; paths only under an allow-root list in the caller's policy; deleting a definition never deletes a disk file |
| Q11 | The agents' frame codec | its own crate with a conformance test; no hvmkit change |
| Q12 | `launch` limits | the approved envelope (2 vCPUs, 256 MiB, one VM); more needs a separate grant and the owner's word |
| Q13 | Install form | a console process; registering a service needs the owner |
| Q14 | First H7 run | Linux direct boot only, not `--legacy-irq` guests |

Inherited and unchanged: W11 to W15, B-Q1 to B-Q11, finding F2 of hvworker's security review, the `primarysource`
restart, the symbol-server authorisation, approval to push, and every partition-run approval.

## Stages

| Stage | State |
|---|---|
| H1 `hvkit-proto` | this commit series: P2 frame codec, bounded JSON, messages, handshake, `OPS`, parity table, golden `capabilities` |
| H3 `hvkit-supervisor`, `hvkit-broker` | done 2026-12-22 (see "Decisions made at H3"); no OS call, tested against a fake worker |
| H2, H4 to H11 | not started; see design section 9. H2 needs the low crate from hvmkit's M4a; H4 is independent of H3 |

## Decisions the design left open, made at H1

1. **The existing crate is copied, not depended on.** `hvmkit-proto` (`crates/hvmkit-proto` of hvworker, read 2026-12-21 at
   hvworker HEAD da6b13c) has a bounded NDJSON line reader, a JSON reader and a worker
   state machine. A path dependency from this repository into `D:\code\hvworker` would make a clean `git archive`
   build impossible (the path is outside the archive), would couple two repositories the design wants joined only
   through the `Control` seam, and `hvmkit-proto`'s message set is the NDJSON-on-stdio shape that design section 5.2
   replaces with framed channels. Its JSON reader is copied into `json.rs` and **extended** with member, item, string
   and key bounds (the design lists member count and string length; `hvmkit-proto` had neither). Its line reader and
   state machine are not copied: P2 frames replace the line reader, and the worker state machine belongs to H3/H4.
   Cost: two JSON readers until hvmkit's side is retired or reconciled. The port is recorded here so a fix to one is
   looked for in the other.
2. **`OPS` holds the first set only** (21 hyperward operations and 7 new ones, 28 rows). A later or never operation is
   not in the table, so the broker cannot reach it and an unknown operation is `NOT_FOUND`. The design's text says
   `NOT_IMPLEMENTED` for a few later ones (the checkpoints, `pause`): `vm_power` keeps `pause`, `resume`, `save`,
   `reset` and `turn_off` as accepted values with `unimplemented` features (so they are refused
   `NOT_IMPLEMENTED`), and the checkpoint operations are simply not in the table. Whether the broker should instead
   answer a listed-but-refused code for every later operation is an owner question; the parity table holds the data
   either way.
3. **Grant, not tier.** `OpInfo.grant` is one of seven (the five hyperward tiers, `launch` and `console`).
   `vm_power` with `action: start` additionally needs `launch` (`ops::VM_POWER_START_GRANT`), enforced by the policy
   engine at H3, not by the table.
4. **The P2 frame is `u32 length | u8 channel | payload`.** The length is little-endian and counts everything after
   itself (1 + payload), as `hvmkit_guestlink::frame` does; there is no type byte, because the channel says what the
   payload is. The payload cap is 64 KiB for every channel. Channels: 0 control, 1 console out, 2 console in,
   3 display (reserved), 4 input (reserved), 5 guest (Q7). An unknown channel, a length of 0 or above the cap, or a
   buffer over two maximum frames fails the reader for good. A frame of the P3 layout is not accepted.
5. **P2 message shapes** follow `control-plane-design.md` section 9.2 with changes: a reply carries `kind` and flat
   members; an error is `{"code":"INVALID_STATE","message":"..."}`; the worker speaks first with a `hello` event; the
   supervisor's `hello` request carries the chosen `proto` and the token; every request carries an `id`. No name is
   final.
6. **P1 error codes are hyperward's numbers** (0 to 11); the P2 wire uses their names. `Internal` (99) is not adopted.
7. **JSON bounds** (the host's choice): depth 16, 1024 values, 64 members per object, 256 items per array, strings
   32 KiB, keys 64 bytes, lines and frames 64 KiB. Numbers are integers only.
8. **Argument names are this crate's.** hyperward's wire casing (`Name`, `MemoryMb`, ...) was reported by another
   session and not re-read: compatibility of member names with hyperward's clients is **unconfirmed**.
9. **The token** is 16 to 128 printable ASCII bytes, compared without an early exit, never printed, checked before the
   version in the handshake.

## Decisions made at H3

The design left these open; they are this stage's choices, not the owner's.

1. **Two crates, not `hvkit-service`.** `hvkit-supervisor` (worker table, state machine, the seams `WorkerHost`,
   `ProcessTable`, `TokenSource`) and `hvkit-broker` (policy, audit, approval, the request pipeline). Both are
   OS-free and depend on `hvkit-proto`; the broker also depends on the supervisor. `hvkit-service` (the binary) is
   H6, where the real seams are bound. A text-level test (`tests/no_os.rs`) keeps both free of the OS.
2. **Time and randomness are arguments.** Every method that needs the time takes `now_ms`; the token and approval-id
   sources are traits (`TokenSource`, `IdSource`). Which OS call fills them is **unconfirmed** and an H5 question.
3. **The default `limits` are the approved envelope** (decision Q12): 2 vCPUs, 256 MiB, one VM alive at a time,
   where hyperward's defaults are 4, 8192 and 20. `limits.vms` counts workers alive when this caller starts another,
   not definitions. Limits also cap `cpus` and `mem_mib` of `create_vm` (with its defaults 1 and 256) and
   `modify_vm`.
4. **Policy file** is hyperward's shape minus what belongs to Hyper-V: `approval_ttl_seconds`, `callers` of
   `sid`, `tiers`, `vms`, `limits{cpus,mem_mib,vms}`, `approval`. Dropped: `audit_file` (the service's concern),
   `max_subscriptions_per_caller` (subscriptions arrive later), `copy_paths`, `vhdkit_cli`, `paths`, `switches`,
   `trust_existing_disks`, and the virtual-TPM limit (in scope, not in the MVP, stage not yet chosen: open item for the owner). Unknown members are refused. An entry
   with no `tiers` is `read` only; an explicit empty list grants nothing. A token with more than 32 SIDs is refused,
   because the intersection could not be complete. `launch` may be listed under `approval`.
5. **State rule per operation** (`policy::allowed_states`): start needs `Off` (the single-instance rule is this row,
   and the supervisor refuses again); shutdown and `guest_open` need `Running`; `modify_vm`, disk changes and
   `delete_vm` need `Off`; `vm_kill`, console attach and write and `vm_stats` need a live worker. These are the
   author's reading of hyperward's "VM must be off" rules and of the design; **unconfirmed** against the owner.
6. **Audit** records carry `ts_ms` (milliseconds since the epoch), not hyperward's calendar text. A record's strings
   are printable ASCII without quote or backslash, so a record is bounded by construction (about 2 KiB worst case,
   asserted under 4096). A state-changing operation (grants `operate`, `launch`, `provision`, `guest-exec`,
   `destructive`) writes `started` first and is refused `BACKEND_FAILURE` when it cannot; `console` and `read`
   operations are not gated. `started` is written before an approval is consumed, so a failed `started` leaves the
   approval unspent.
7. **Approval** compares the canonical request text (members sorted at every level, no request `id`) instead of a
   SHA-256 of it, because the crate has no hash and no dependency. A SHA-256 is **unconfirmed** as needed. The
   approver may not be any SID of the caller's token, must be elevated, and the table holds 5 live entries per
   caller and 100 in all. A held request answers `APPROVAL_REQUIRED` with the id and a summary in the error text.
8. **Forced stop**: `Stop{Force}` now, then the supervisor terminates the process after `KILL_WAIT_MS` (5 s); the
   row ends `Stopped` with `HostStopped` (decision O3 puts the grant at `destructive`). A graceful stop sends
   `Stop{Graceful, then: PowerOff}` and relies on the silence timeout if the worker never answers.
9. **Orphans**: any worker-image process not owned by a row is a leak, whatever its parent; this assumes one
   service per host (**unconfirmed**).
10. **Executed by the broker at H3**: `whoami`, `capabilities`, `list_vms`, `worker_list`, `create_vm`, `delete_vm`,
    `vm_power` (start, shutdown) and `vm_kill`. Every other operation is decided by the engine and then answers
    `NOT_IMPLEMENTED` ("not wired at stage H3").

11. **Review fixes after H3** (a read-only review of the three crates, each fix with a test seen failing without it):
    a refusal by the policy is recorded through the per-caller limiter, and a routine record (a refusal, or the
    outcome of an operation that does not change state) is not written when the sink has under `AUDIT_RESERVE_BYTES`
    (64 KiB) free, so a flood of either cannot make state-changing operations fail for everyone (a granted caller
    that changes state over and over can still fill the sink; rotation is H6 and **unconfirmed**); the limiter
    reuses a slot whose caller has its whole allowance back and owes no dropped notice, and counts a newcomer it had
    no slot for (`limiter_full`); a caller without `read` gets one answer for an unknown VM, an `expect_state` that
    does not match and a state the operation does not apply in (a launch-limit refusal and the operation's own
    success still tell such a caller the VM was in a usable state); the dropped-record count rides on the caller's
    next record of any kind; the `approver` is stored on the approval and named on `consumed`; `pending()` does not
    list a lapsed entry; and the five guest-session operations with no grant (`guest_hello`, `guest_read`,
    `guest_resize`, `guest_kill`, `guest_close`) answer `NOT_IMPLEMENTED` to everyone until stage H9 has sessions. The
    supervisor counts a row that still holds a process against the live cap, ignores events from a worker whose
    run has ended or failed, takes the pid in `on_exit`, keeps the first kill deadline, counts a forced termination
    only when the process is gone, and fails a worker that never finishes starting.

12. **Second review pass** (three more read-only reviews of the fixes, each fix again seen failing when broken).
    *Correction*: decision 11 said a flood of refusals could no longer fill the sink; the first fix left two paths
    open, an approval hold repeated by asking again, and the refusal of a hold when the table or the caller's share was
    full or the operator had denied it. Both now go through the limiter and the reserve (`denied_outcome`).
    *Accepted trust level, pinned by a test*: a request that is allowed, writes `started`, and then fails (a delete
    with the wrong name) costs two full records every time, unlimited. Limiting them would leave a `started` with no
    outcome or an effect with no `started`, and the caller holds a grant the operator gave; the answer to a caller
    that abuses one is log rotation (H6, **unconfirmed**) and revoking the grant.
    *Dropped counts*: a routine record lost to the reserve or to a failed write is added to the caller's debt; with no
    slot for the caller, or when a slot with a debt is reused, the count moves to a shared one that the next record
    written, of any caller, carries as `suppressed_other`. A slot is reclaimed once its caller has its whole allowance
    back, debt or not.
    *Hidden*: for a caller without `read` the launch-limit refusals and the approval hold on an operation that names a
    VM give the same hidden answer as an unknown VM, so such a caller **cannot be held for approval and so cannot get
    an approved operation on a VM**; it needs `read` to ask. The alternative (hold first, check on the retry) would
    skip the state rule on the approved run.
    *Supervisor*: `terminate` that finds no such process counts as gone (`HostError::NoSuchProcess`); a process that
    keeps refusing is given up after `MAX_TERMINATE_ATTEMPTS` (10) tries, counted in `terminate_abandoned`, and the
    orphan scan then reports it; the start has its own timeout `start_timeout_ms` (default 30 s, clamped to
    `START_TIMEOUT_MS` 5 s to 600 s, counted in `start_timeouts`, not `silent_workers`). A start of another VM is
    refused for the moment between a worker's `Ended` and the next `tick` that reaps its process: that is intended,
    the live cap counts processes, and the test `a_lingering_process_still_counts_against_the_live_cap` pins it.
    *Approvals*: `deny` clears the approver (a lapsed denied entry names none); `len` and `is_empty` take `now_ms`
    and skip lapsed entries, as `pending` does.

13. **Third review pass** (three more read-only reviews; each fix seen failing when broken).
    *Approval summary*: the summary an operator saw was the request in wire order cut to 200 characters, so a long
    argument could hide the ones that matter while the approval stayed bound to the whole request. The operator is
    now shown the canonical text the approval is bound to, whole (`pending` lists it; the reply to the caller is cut
    by the reply layer as before). A request over `MAX_SUMMARY` (now 2048 bytes) or with a character that is not
    printable ASCII is refused `POLICY_DENIED` and not held (`summary_refusals`). A request that needs approval but
    cannot run at this stage (an operation `execute` does not wire, or `create_vm` without `kernel`) is refused before
    it is held, so no approval is spent on it (`unrunnable_refusals`).
    *Supervisor*: a stop has a deadline, the grace (at most `MAX_SHUTDOWN_WAIT_MS`, also the default; a longer one is
    refused) plus `KILL_WAIT_MS`, set by `stop` (which now takes `now_ms`), by a worker that says it is `Stopping`, and
    pulled in by a kill; a pending stop or kill suppresses the silence check, so a quiet worker ends as a forced stop.
    The start timeout holds until the worker is `Running`, not only until the start Ack, and a `State` reply to the
    start is applied. A process given up on after `MAX_TERMINATE_ATTEMPTS` is kept as `leaked`: the row ends
    (`Failed`, not a forced termination), but the process still counts against the live cap and blocks a second worker
    for that VM until `on_exit` or the orphan scan sees it gone. `reap_orphans` counts a process already gone as
    ended; `terminate_attempts` resets when the process exits.
    *Audit*: a clock that goes back no longer stalls the limiter's refill or pins slots; a VM id written as `?`
    (`ids_unwritable`) and a cut `op_hint` (`strings_cut`) are counted; an `expired` record that cannot be written is
    counted (`expiry_unrecorded`); the reserve is checked against the largest record, so a routine write never takes
    the sink below `AUDIT_RESERVE_BYTES`.
    *Not changed*: a caller with `read` can fill the log down to the reserve, which then drops routine records of other
    callers (counted, and carried as `suppressed_other`): that is the trade-off of decisions 11 and 12. A caller without
    `read` can still learn from the answers of the operations `execute` does not wire (`modify_vm`, the disk
    operations) that a VM exists and is `Off`; it goes away as they are wired (**unconfirmed** which stage), and
    deciding it in `decide` would change every policy table test.

## Caps and counters added at H3

All in `hvkit-proto/src/limits.rs`, none measured. Each is refused past the cap with a counter and a test that
fails when the cap is off by one: `MAX_WORKERS` 64, `MAX_LIVE_WORKERS` 16, `SILENT_TIMEOUT_MS` 1 s to 300 s (clamped,
`config_clamped`), `KILL_WAIT_MS` 5 s, `MAX_PROCESS_SCAN` 4096 (`scan_truncated`), `MAX_VM_NAME` 64, `MAX_VIEWERS` 4
(`viewer_refusals`, from H1), `MAX_POLICY_ENTRIES` 32, `MAX_CALLER_SIDS` 32, `MAX_SID` 184, `MAX_SCOPE_VMS` 16,
`MAX_APPROVAL_RULES` 16, `APPROVAL_TTL_SECONDS` 10 to 3600, `MAX_APPROVALS_PER_CALLER` 5, `MAX_APPROVALS` 100 (both
`table_full_refusals`), `MAX_SUMMARY` 2048 (`summary_refusals`), `MAX_AUDIT_STRING` 160 (`strings_cut`), `MAX_AUDIT_RECORD` 4096,
`MAX_MEMORY_SINK_BYTES` 1 MiB (a failed write, `refused_full`), `BAD_REQUESTS_PER_MINUTE` 60 (`suppressed`),
`MAX_LIMITER_CALLERS` 256 (`limiter_full`), `AUDIT_RESERVE_BYTES` 64 KiB (`reserve_refused`), `START_TIMEOUT_MS` 5 s to 600 s (`start_timeouts`), `MAX_TERMINATE_ATTEMPTS` 10 (`terminate_abandoned`). Every counter is bumped with `hvkit_proto::limits::bump`, which saturates.

## Unconfirmed

- Whether any member name or error text matches hyperward's; whether hyperward's main pipe sends a request `id`.
- Every bound's fitness for a real console or a real `start` definition; none is measured.
- That `hvkit-proto`'s P2 shapes survive contact with the `Control` seam of H4.
- `audit_tail`'s argument (`count`) and the guest operations' member names: invented here from the shapes the design
  quotes (`session`, `channel`, `timeout_ms`, `pty{cols,rows}`, base64 `data`).

## The parity source

The 53 names, tiers and `NamesVm` flags in `crates/hvkit-proto/tests/parity.rs` are a copy of `OpCatalog.All` in
`D:\code\hyperward\src\HyperWard.Core\OpCatalog.cs`, read in full on 2026-12-21. That file's last commit is
`ddaaefccd68c937c596ca370d522732c108b9725` (2026-12-14) and its working copy was clean at the reading. The parity test
fails when that list and the parity table disagree; to follow hyperward, update the golden from a newer reading and
classify what the test reports.

## Provenance of the copied code

`crates/hvkit-proto/src/json.rs` is derived from `crates/hvmkit-proto/src/json.rs` of `D:\code\hvworker`, read at
hvworker HEAD `da6b13c` (2026-12-21; the crate was formerly named `hvworker-proto`, same files). Changes: added
`MAX_MEMBERS`, `MAX_ITEMS`, `MAX_STRING` and `MAX_KEY` bounds with their errors. Nothing else was copied: `frame.rs`
(NDJSON `LineReader`), `message.rs`, `worker.rs`, `console.rs` and `fake.rs` stay in hvworker. The decision is copy
with a recorded source, not a path dependency, so the two checkouts are not coupled; a fix to either parser should be
looked for in the other.
