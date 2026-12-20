# Orphaned `relay-*.exe` during `cargo test --workspace`

Investigated 2026-12-19. Read-only on the live tree; the reproduction ran on a `git archive HEAD` copy with its own
`CARGO_TARGET_DIR`, both outside the repository.

## Summary

Not reproduced. `hvworker-guestlink` spawns no child process. `relay-<hash>.exe` is the cargo test binary built from
`crates/hvworker-guestlink/tests/relay.rs`, so an orphan with that name is a test run that stayed alive after its
parent `cargo` was killed or timed out, not a helper that a test failed to reap.

The one unbounded wait found, `Listener::stop`, was bounded afterwards in 4f875d9 (see "Resolution" at the end); the orphan itself was never reproduced.

## Evidence

- `Command::new` appears nowhere under `crates/hvworker-guestlink` (src or tests). The only threads are the
  relay's own (`guestlink-accept`, a reader and a writer per connection, in `src/relay.rs`), and the client sockets in
  the tests are in-process loopback `TcpStream`s.
- `Get-Process` for `relay*` and `hvworker*` at the time of the check: none running.
- Five runs of `cargo test -p hvworker-guestlink` on the clean copy, each under a 120 s wall limit: every run took 5 to
  7 s (the first included a build) and every suite reported `ok` (unit 0, gaps 5, relay 20, slots 9, doc 0). No
  `relay*` process was left after any run. The wrapper's `ExitCode` read back empty (a `Start-Process -PassThru` quirk),
  so the verdict rests on the `test result: ok` lines, not on an exit code.

## What can make such a process outlive its parent

1. Test code is bounded: `Rig::until` panics after 40 s (`tests/common/mod.rs`), and the client sockets are
   non-blocking. A test that waits is therefore bounded at 40 s per wait, not unbounded; a full run was 2 s, so a
   run that exceeded minutes was not waiting in that loop.
2. Hazard in the library, not in the tests (unproven when this was written, fixed since: see "Resolution"): `Listener::stop` (`src/relay.rs`, called from `Relay::drop`
   and `stop_serving`) connects to its own address with a 2 s timeout and then does an unconditional `t.join()` on the
   accept thread. If that self-connect cannot reach the listener (backlog full, a local filter driver or antivirus
   delaying loopback), the accept thread stays in `accept()` and the join blocks forever inside `Drop`. This would
   show up as a test binary that never exits, and it is the only unbounded wait found. It was not observed. It is
   outside this task's scope (no edit to `src/`), so it is recorded here for the owner.
3. Killing `cargo` (a tool timeout) does not kill the test binary it started on Windows; the binary then survives as
   an orphan for as long as it takes to finish or hang. The wrapper used here ends the whole tree with
   `taskkill /T /F` on our own pid only.

## Test-side fix

None needed: there is no spawned child to guard, and the only unbounded wait is in `src/relay.rs`. No test file was
changed, so there is no patch to commit; the only file to commit is this document.

## Suggested follow-up (owner decision, not done)

Bound `Listener::stop`: replace the unconditional `join` with a loop on `JoinHandle::is_finished()` that retries
the self-connect a few times and gives up (leaking the thread) after a deadline, and add a test that fails first.
If the hang recurs, capture the pid and `Get-CimInstance Win32_Process` command line and a dump before killing it.

## Resolution

Fixed in 4f875d9 (2026-12-19), after this note was written; the analysis above is kept as it was. `Listener::stop` in
`crates/hvworker-guestlink/src/relay.rs` no longer joins the accept thread unconditionally. It raises the stop flag, then
loops on `JoinHandle::is_finished()`: each pass it repeats the self-connect (250 ms timeout, `WAKE_CONNECT_TIMEOUT`) and
sleeps 2 ms (`STOP_POLL`), and when a 2 s deadline (`STOP_DEADLINE`) passes it drops the handle, which detaches the thread (it
exits by itself the next time `accept` returns). `stop` returns `true` when it joined and `false` when it detached, a second
call is a no-op, and a counter of live accept threads (`ACCEPT_THREADS`) lets a test see growth. `Relay`'s `Drop` therefore
cannot hang on it.

Seven tests in `crates/hvworker-guestlink/src/relay/tests.rs` cover it: `stop_detaches_a_stuck_accept_thread_instead_of_joining_it`,
`stop_retries_the_wake_up_until_one_lands`, `stop_after_the_thread_already_ended_joins_at_once`,
`relay_drop_does_not_hang_on_a_stuck_accept_thread`, `stop_listener_twice_and_after_shutdown_is_harmless`,
`many_listeners_created_and_dropped_leave_no_thread_behind` and `stop_under_a_connection_flood_is_bounded`. They were listed
and passed on a `git archive` copy of 4f875d9 (1692 passed, 0 failed across the workspace, 2026-12-19).

What this does not show: that the orphaned `relay-<hash>.exe` of the original report came from this join (it was never
reproduced), and that each new test fails against the old unconditional join (not re-checked in this edit). Point 3 above
(a killed `cargo` leaves its test binary running on Windows) is unchanged and outside the library.
