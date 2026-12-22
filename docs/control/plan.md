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
| H2 to H11 | not started; see design section 9. H2 needs the low crate from hvmkit's M4a; H3 and H4 are independent of each other |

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
