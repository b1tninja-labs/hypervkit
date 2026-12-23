# hypervkit

An all-Rust replacement for hyperward as a manager of
hvmkit (the `D:\code\hvworker` repository) virtual machines: a supervisor and broker, a command-line client, guest agents and, later, a
viewer. The design is `hvworker/docs/hypervkit-design.md`; this repository follows its stages.

**Status (2026-12-22): stages H1 and H3.** Three crates, all pure and tested with fakes. None starts a partition, a
VM, a process or a thread, none does I/O, and none has a dependency beyond `std` and each other. Nothing here has run
against a real partition, so every operation in the table has status `written`, never `verified`.

- `hvkit-proto` (H1): the protocols, below.
- `hvkit-supervisor` (H3): the worker table and its state machine against a fake worker host: single-instance rule,
  live cap, handshake, graceful and forced stop, heartbeat, crash classification, viewer cap, orphan scan.
- `hvkit-broker` (H3): the policy engine and the policy file, the audit writer on an in-memory sink, the approval
  state machine, and the broker that joins them to the supervisor (one request line in, one reply out).

`hvkit-proto` holds:

- the P2 frame codec: channels multiplexed over the one pipe pair between supervisor and worker;
- a hand-written bounded JSON parser (depth, value, member, item, string and key limits; duplicate keys refused);
- P2 messages and the version-and-token handshake;
- the `OPS` table of P1 (clients and the broker) with argument schemas, and a checker for request lines;
- the parity table: hyperward's 53 operations, each classified once as first, later or never;
- the `capabilities` reply, with a golden copy.

Commands: see `AGENTS.md`. Decisions and open points: `docs/plan.md`.
