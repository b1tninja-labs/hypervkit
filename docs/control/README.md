# hypervkit

An all-Rust replacement for hyperward as a manager of
hvmkit (the `D:\code\hvworker` repository) virtual machines: a supervisor and broker, a command-line client, guest agents and, later, a
viewer. The design is `hvworker/docs/hypervkit-design.md`; this repository follows its stages.

**Status (2026-12-21): stage H1 only.** The one crate, `hvkit-proto`, is pure and tested with fakes. It starts no
partition, no VM and no thread, does no I/O and has no dependency beyond `std`. Nothing here has run against a real
partition, so every operation in the table has status `written`, never `verified`.

`hvkit-proto` holds:

- the P2 frame codec: channels multiplexed over the one pipe pair between supervisor and worker;
- a hand-written bounded JSON parser (depth, value, member, item, string and key limits; duplicate keys refused);
- P2 messages and the version-and-token handshake;
- the `OPS` table of P1 (clients and the broker) with argument schemas, and a checker for request lines;
- the parity table: hyperward's 53 operations, each classified once as first, later or never;
- the `capabilities` reply, with a golden copy.

Commands: see `AGENTS.md`. Decisions and open points: `docs/plan.md`.
