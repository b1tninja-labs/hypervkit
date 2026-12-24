# Security review, 2026-12-20

Read-only review of the code written in the two days before HEAD `cab3d04`. Nothing in the tree was changed except this file.
Line numbers are those of `git archive HEAD` (the live tree has uncommitted edits to `vm/config.rs` that shift lines by 8).
No partition, `#[ignore]` test, VM or Hyper-V script was run, and `D:\hurd` was not touched. The throwaway tests ran against a
`git archive` copy under `D:\temp\claude\s\783438191693\scratchpad\sec` (target directory outside the repository).

`docs/` has no threat-model document (`docs/threat-model*` does not exist); the attacker models below are therefore this
review's own: **guest** (code in the partition, fully controls every register, ring byte and GPADL), **local user** (any
other process or logon session on the host that can reach 127.0.0.1 or pass arguments) and **file content** (a kernel,
initrd, ELF, module or disk image the operator names).

## Summary

| Severity | Count | Findings |
|---|---|---|
| High | 0 | none: no memory-safety, privilege or host-file-write path was found |
| Medium | 2 | F1, F2 |
| Low | 5 | F3, F4, F5, F6, F7 |
| Info | 5 | F8 to F12 |

**Status at 39bc014 (2026-12-20):** fixed since this review: F1 (1e234ea), F3 (60b6a15), F4, F5 (a5c4de0), F7 (1e234ea) and F12; fixed in part: F6 (1e234ea, a95df0c) and F8 (a5c4de0, 5cfee29); open: **F2** (an owner decision), F9 to F11 as written. Each finding below carries its own dated note; the text of the findings is as read at `cab3d04`. Nothing was confirmed on a real partition. Tests: `hvmkit-guestlink/tests/relay_hardening.rs` (14) and `link_caps.rs` (14), `hvmkit-vm/tests/disk_open_hardening.rs` (10); passed 2026-12-20 on a `git archive` copy of 39bc014. **Update (e380474, 23520b2, 2026-12-20):** F8 stays fixed in part, with one more site pinned by a test (see the note under F8); the status of the other findings is unchanged.


Items **confirmed** below were reproduced by a throwaway test or probe; **by reading** means the code path was read and no
run was made; **speculation** is labelled.

## Findings

### F1 (Medium, confirmed by test): the Hyper-V socket relay has no connect timeout and no half-close or idle timeout; a silent guest or an idle local client pins every slot for ever

* Where: `crates/hvmkit-guestlink/src/hvsock_relay.rs:243` (`serve_client`, slot taken), `:289` to `:395` (`pump`, which
  ends only when both sides are finished or on error or `stop`), `crates/hvmkit-guestlink/src/hvsock_link.rs:258`
  (`time_out_connecting`, the only thing that ends a connection stuck in `Offered` or `Connecting`).
* Attacker: guest (never answers the connect request, or accepts and never closes), or local user (connects and sends nothing, or
  sends FIN and never reads). The vsock relay has `connect_timeout` and `shutdown_timeout` (`relay.rs`); this relay has neither.
* Scenario: nothing in the repository calls `time_out_connecting` (`grep` over `crates/`: the definition and a doc comment
  only), so a connect request the peer never answers stays `Connecting` for ever and its thread polls every millisecond.
  After the default 16 such connections `live_connections() == 16` and every later client is closed at once
  (`refused_at_cap`). The same holds for a connection the guest accepted when the local side then half-closes and the guest
  never ends its side, and for a local client that connects and idles (no read, no write).
* Repro (scratch copy, `crates/hvmkit-guestlink/tests/sec_probe.rs`, both passed): with `HvSockRelayConfig { max_connections: 4 }`
  and port 5000 allowed, four `TcpStream::connect` that nobody answers; after 4 s `relay.live_connections() == 4`,
  `link.stats().timed_out == 0`, and a fifth client reads `Ok(0)` with `refused_at_cap == 1`. Second test: guest accepts, client
  writes two bytes and shuts down its write side, after 4 s `live_connections() == 1`.
* Fix: give `HvSockRelayConfig` a `connect_timeout` and an `idle_timeout` (the vsock relay's `connect_timeout` and
  `shutdown_timeout` are the model), have `pump` call a new `HvSockLink::time_out(id)` (or the accept thread call
  `time_out_connecting` on a timer), count each in `HvSockRelayStats`, and make a timed-out connection end with
  `CloseCause::Timeout`. Add `idle_for_less_than_the_timeout_is_kept` and one test per timeout.
* Test to add: a peer that never answers, with `connect_timeout` 200 ms, frees the slot within 1 s and the next client is
  served; a guest that never closes after a local FIN frees it within `idle_timeout`.

**Update 2026-12-20 (1e234ea): F1 is fixed.** `HvSockRelayConfig` has `connect_timeout` (default `DEFAULT_HV_CONNECT_TIMEOUT` 10 s) and `idle_timeout` (default `DEFAULT_HV_IDLE_TIMEOUT` 120 s); a connection that is never answered, or a local FIN against a guest that never ends its side, or an idle local client, ends and gives its slot back, counted in `HvSockRelayStats::connect_timed_out` and `idle_timed_out`. A connection whose local reader is backpressured gets a longer grace than a quiet one (a95df0c, `BACKPRESSURE_IDLE_FACTOR` 4). Tests in `relay_hardening.rs`: `a_guest_that_never_answers_gives_every_slot_back_and_the_next_client_is_served`, `a_local_fin_against_a_guest_that_never_ends_its_side_is_cut_after_the_idle_timeout`, `an_idle_local_client_is_cut_and_its_slot_reusable`, `idle_for_less_than_the_timeout_is_kept`; passed 2026-12-20 on a `git archive` copy of 39bc014.


### F2 (Medium, by design and documented; the exposure is latent): the loopback port has no access control

* Where: `hvsock_relay.rs:106` to `:140` (`serve_on` refuses non-loopback addresses; `accept_loop` at `:221` admits any
  loopback peer), `relay.rs` `serve_loopback` for the vsock relay.
* Attacker: local user, a service account, another logon session or any process on the host.
* Scenario: whoever connects to the port speaks to the guest service behind it with the operator's authority. With the default
  empty allow-list this is nothing (confirmed below); once a caller allows a port (for example a Windows guest's file-copy or
  exec service) every local principal can use it.
* Confirmed: `serve_on` returned `InvalidInput` for `0.0.0.0`, `::`, `192.168.1.5` and `::ffff:127.0.0.1`; a relay over a default
  `HvSockLink` closed a client at once and counted `refused_by_link: 1`. `HvSockRelay` has no caller outside its tests today
  (`grep`), so nothing is exposed yet.
* Port hijack, **refuted**: a second process binding the same loopback port with `SO_REUSEADDR` was refused (`WSAEACCES`) while
  a std `TcpListener` held the port, so a fixed `bind_port` cannot be taken over by a later bind on this OS.
* Fix: before any caller allows a port, add a per-listener secret (a first-line token or a challenge) or move to a named pipe with
  an ACL for the current user; until then keep `bind_port` 0 and print the port to the owner only. Add a test that a connection
  that does not present the token is closed without opening a channel.

**Update 2026-12-20 (39bc014): F2 is still open.** Nothing was added: the owner decides on a per-listener token or a named pipe with an ACL before any caller allows a port. The bind is still loopback only, the allow-list still empty by default, and the aggregate memory caps (`RELAY_TOTAL_MEMORY_CAP`) limit what one local client can hold but do not keep a local principal out.

**Update 2026-12-23 (read at 6dbd533): F2 still holds, latent.** Both listeners (`crates/hypervkit-guestlink/src/hvsock_relay.rs`, `HvSockRelay::serve_on`; `relay.rs`, `LinkHandle::serve_loopback`) admit any loopback peer. No crate in this workspace depends on `hypervkit-guestlink`, so no binary here opens either port. The empty allow-list guards only the Hyper-V socket relay: `serve_loopback` has none and serves every client the guest port its caller named. The owner's answer to Q7 (`docs/control/plan.md`) is that the product carries guest traffic on a `guest` channel of P2 and the TCP relay stays library-only for tests. Securing the TCP relay itself changes who may connect or how (a token line, a named pipe, or a same-user check on the peer), so nothing was built. A layer test (`no_crate_ships_the_unguarded_guest_link_relay`) now fails if any crate takes a normal dependency on the relay crate; F2 stays open.

### F3 (Low, by reading): unchecked `rip + length` in the memory-access exit

* Where: `crates/hvmkit-vm/src/vm/exits.rs:197`, `let next = exit.rip + u64::from(op.length);`. Every other exit uses
  `next_rip` (`checked_add`, `run_loop.rs:11`) and `handle_exit` ends the run on overflow; the memory path does not.
* Attacker: guest. A guest with paging on that executes an MMIO `mov` whose last byte is at the top of the address space
  (`RIP` near `0xFFFF_FFFF_FFFF_FFFF`) reaches it with the chipset or a PCI BAR mapped.
* Scenario: in a debug or test build the add panics inside the monitor thread; in a release build (the workspace sets no
  `overflow-checks`) it wraps and the guest resumes at a small address. A panic is the guest ending the host process.
* Fix: `let next = exit.rip.checked_add(u64::from(op.length)).ok_or_else(|| "instruction pointer overflows after the memory exit".to_string())?;`
* Test: a memory exit with `rip = u64::MAX - 1` and a 3-byte `mov` ends the run with `Ending::Unhandled`, no panic.

**Update 2026-12-20 (60b6a15): F3 is fixed.** The memory-access exit now goes through `mmio_bridge::emulate`, which adds with `checked_add` in 64-bit code and returns `BridgeError::RipOverflow` (counted as `instruction pointer overflow` in `RunReport::mmio_refusals`), so the run ends with an error instead of panicking in a debug build or wrapping in a release build; in 32- and 16-bit code the pointer wraps at the code size. The test is `vm::exits::tests::a_64_bit_instruction_that_ends_past_2_to_the_64_ends_the_run_without_panicking` (passed 2026-12-20 on a `git archive` copy of 60b6a15). The other eleven findings are unchanged by that commit; the summary table above is as written at 9aa07b6.

### F4 (Low, by reading): the read-only disk file is read through a shared handle with `seek` then `read_exact`

* Where: `crates/hvmkit-vm/src/vm/config.rs:323` to `:335` (`ReadOnlyFile`, `Arc<File>` shared by every backend `make()`
  returns), `:333` seek, `:335` `read_exact`.
* Attacker: none external; a correctness and integrity hazard for the guest's disk. The comment says each read seeks first so
  sharing is safe, which holds only for one thread: two backends reading concurrently interleave seek and read on one cursor
  and return the wrong sector. `VmConfig` is `Clone` and "two partitions in one process" is an open owner decision.
* Fix: use positional reads (`std::os::windows::fs::FileExt::seek_read` in a loop until the buffer is full) so no cursor is
  shared. Test: two threads reading different sectors of one `WindowsDisk` 10 000 times each never see the other's data.

**Update 2026-12-20 (a5c4de0): F4 is fixed.** The read-only disk is read positionally, so no seek cursor is shared. Test: `disk_open_hardening.rs::concurrent_backends_over_one_handle_never_see_each_others_sectors`; passed 2026-12-20 on a `git archive` copy of 39bc014.


### F5 (Low, confirmed by probe): `WindowsDisk::from_file` path handling

* Where: `config.rs:251` to `:272`.
* What holds: a directory is `NotAFile`; `NUL`, `\\.\NUL`, `CON`, `\\.\C:`, `\\.\PhysicalDrive0` and a missing pipe all fail in
  `metadata` or `open` (probe results: `Uncategorized`, `InvalidInput`, `PermissionDenied`, `NotFound`), so no device is
  opened; the file is opened read-only; the error carries only an `ErrorKind` and no path (`Display` at `:194`).
* Issues:
  1. A UNC path is accepted: `\\localhost\C$\Windows\notepad.exe` and `\\?\C:\...` opened and measured. A remote UNC path makes
     Windows authenticate to that server (forced NTLM). Attacker: whoever chooses the argument (a wrapper that passes a path
     from an untrusted source; a human typing their own path is not an attacker).
  2. The handle is opened with the default share mode, so another process can write or truncate the image while the guest reads
     it: torn reads, or `read_exact` fails and the guest sees MEDIUM ERROR. The length is taken once at open.
  3. A device name fails as `Io(Uncategorized)` and prints "the disk image cannot be read: uncategorized error", not
     `NotAFile`; the documented error for "not a regular file" is not what the operator sees.
* Fix: refuse a path that starts with `\\` unless it is `\\?\` followed by a drive letter; open with
  `OpenOptionsExt::share_mode(FILE_SHARE_READ)` so writers are refused; map a `metadata` failure of a reserved device name to
  `NotAFile`. Test: UNC path refused; second open for write while the disk is live fails.

**Update 2026-12-20 (a5c4de0): F5 is fixed.** A network path (UNC) and a device-namespace path are refused by category without touching the network, for the Windows disk and the IDE disk alike; the image is opened with share-read, so a writer is refused while the disk lives; a link is judged by what it resolves to; the error names no path. Tests in `disk_open_hardening.rs`: `a_network_path_is_refused_by_category_without_touching_the_network`, `a_device_namespace_path_is_refused_by_category_and_not_as_a_raw_io_error`, `the_ide_disk_applies_the_same_policy`, `while_the_disk_lives_no_one_can_open_the_image_for_writing`, `a_link_is_judged_by_what_it_resolves_to`; passed 2026-12-20 on a `git archive` copy of 39bc014.


### F6 (Low, by reading): `HvSockWire` pending-cap pruning and dropped release events strand connections

* Where: `hvsock_wire.rs:276` (`prune`: with a cap below the link's, the oldest pending entry is dropped, so its result is
  `Unmatched` for ever and the connection stays `Connecting`); `hvsock_link.rs:123` (`push_closed` drops a `Closed` event when
  the event queue is full, counted in `events_dropped`, so the `VMBus` side never closes the guest end).
* Attacker: guest, only if the integrator sets `with_pending_cap` below the link cap or does not drain `next_event`. Defaults
  (cap equals the link maximum) are safe. Combined with F1 the stranded connection also holds a relay slot.
* Fix: on a pruned pending entry call `time_out` for that connection; keep `Closed` events in a separate unbounded-by-count but
  per-connection (one bit per `ConnId`) set so none is lost. Test: cap 1, two requests, the first connection ends `Timeout`.

**Update 2026-12-20 (1e234ea, a95df0c): F6 is fixed in part.** A pruned pending entry now times its connection out (`a_pruned_pending_entry_times_its_connection_out`); a `Closed` event the queue could not hold goes to a bounded overflow set and is delivered once each after it (`closed_evicted` counts an eviction when the set itself is full), so a close can still be lost when the overflow set overflows. Tests: `relay_hardening.rs` and `link_caps.rs` (`closes_that_did_not_fit_the_queue_are_delivered_once_each_after_it`, `a_full_overflow_set_evicts_its_oldest_and_counts_it`); passed 2026-12-20 on a `git archive` copy of 39bc014.


### F7 (Low, by reading): one thread per connection polling every millisecond

* Where: `hvsock_relay.rs:389` (`thread::sleep(IDLE)` with `IDLE` = 1 ms).
* Attacker: local user. Each idle connection costs a thread and 1000 wakeups a second; the default cap is 16, the maximum 256
  (256 000 wakeups a second). Combined with F1 they never end.
* Fix: back off (1 ms doubling to 50 ms while idle) or block on a socket readiness primitive; test that an idle connection's
  wakeups per second stay below a bound (count loop turns).

**Update 2026-12-20 (1e234ea): F7 is fixed.** The idle poll backs off instead of sleeping 1 ms every turn (`IDLE_MAX` 10 ms). Test: `link_caps.rs::an_idle_connection_wakes_far_less_than_once_a_millisecond`; passed 2026-12-20 on a `git archive` copy of 39bc014.


### F8 (Info): host-side `u32` counters that a guest drives with plain `+= 1`

`crates/hvmkit-vm/src/chipset_host.rs:481, 500, 509, 530, 545, 561` (`refused`, `ioapic_accesses`, `hpet_accesses`,
`rtc_accesses`). A guest can make one exit per access; 2^32 of them take far longer than the 60 s envelope, so this is not
reachable today, but a debug build would panic and a release build wrap. Use `saturating_add` as the rest of the project does.

**Update 2026-12-20 (a5c4de0, 5cfee29): F8 is fixed in part.** The six `chipset_host` counters named here, the PCI delivery counters, the hypercall counters and the exit counters now use `saturating_add`; other host-side `+= 1` on guest-driven counts were not re-audited. Tests: `a_hypercall_counter_saturates_instead_of_wrapping` and the chipset host saturation tests; passed 2026-12-20 on a `git archive` copy of 39bc014.

**Update 2026-12-20 (e380474, 23520b2): F8 is still fixed in part, and more of it is now pinned by tests.** `crates/hvmkit-vm/tests/pci_dropped.rs` (4 tests, no code change) reads `PciHost::dropped` through its public field: a new host has dropped nothing, an `INTx` the host cannot deliver is counted once and noted, the level stays asserted until read so each poll counts one more, and the counter saturates at `u32::MAX` instead of wrapping (`the_counter_saturates_at_u32_max_instead_of_wrapping`). The two increment sites of `deliver_msi` in `vm/exits.rs` (lines 133 and 151) are not reachable from that file; the refused-request site is read by `vm::exits::dispatch_tests::a_refused_msi_is_counted_as_dropped_and_noted` (23520b2). **The undecodable-message site (line 133) still has no behavioural test**; it is held only by the source scan `no_guest_driven_counter_in_the_exit_handlers_uses_a_plain_increment` (no `+= 1` in `exits.rs`). Other host-side `+= 1` on guest-driven counts were still not re-audited. The half-built GPADL bound of e380474 (`MAX_INCOMPLETE_GPADLS`, `MAX_INCOMPLETE_GPADL_AGE`) answers the dead-slot part of `docs/bounds-audit-2026-12-20.md` U6; it is not one of the numbered findings of this review. Passed 2026-12-20 on a `git archive` copy of 73127af.


### F9 (Info): guest-controlled string I/O holds

By reading `hvmkit-sys/src/io.rs`, `vm/string_io.rs` and `vm/exits.rs`: count is masked to the address width and capped at
`MAX_STRING_ELEMENTS` (4096) per exit; `df` steps down with `checked_sub`; an offset that would pass the width, or a base plus
offset that overflows, is `OffsetWrap`; every address goes through `GuestMemory::read/write`, which checks `offset + len`
against the one block and returns `None` otherwise (`hvmkit-sys/src/run.rs:122,140`); `CR0.PG` set (which includes every
64-bit guest) is refused before any address is used (`string_io.rs:355` onward); nothing is written back on an error. Accepted
residual points, none a host risk: segment limits and rights are not checked (the guest reaches only its own RAM block); the
`0x67` and segment-override decode reads `InstructionBytes`, which the hypervisor copied from guest memory after the CPU
executed the instruction, so a second vCPU can make them disagree with what ran (wrong width or segment for that one guest
access); a 32-bit `rep` with `rcx = 0` zero-extends `rsi` or `rdi` where hardware leaves them alone; any refusal ends the whole
run, which the guest can do to itself anyway.

### F10 (Info): synthetic video, HID, netvsc, boot, chipset and the SCSI disk hold

By reading, no finding:
* `synthdev/video.rs` and `hid.rs`: every message is length-checked against `MAX_MESSAGE_LEN`, every field read with
  `u32_at` and friends, shape assembly keeps counts only (no allocation from guest sizes; `MAX_SHAPE_DIM` 256, chunk 8 KiB),
  `situation` computes `offset + pitch * height` in `u64`, EDID is a constant. The guest-chosen `vram_gpa`, mode and dirty
  rectangle are only published as statistics; nothing in the host reads them (`grep` for `mode()`, `vram_gpa()`, `take_dirty`).
* `hvmkit-netvsc/src/data.rs`: `parse_rndis_data` bounds every offset with `checked_add`; the hybrid send in
  `responder.rs` (`read_data_message`) bounds the index against the GPADL's section count, the size against the section, and the
  ranges against what is left of `MAX_DATA_MESSAGE`. `link.rs` caps frame size and queue length.
* `hvmkit-boot`: `elf.rs` checks table bounds, per-segment file and memory bounds, alignment, overlap and a 1 GiB total, all
  with checked arithmetic; `loader.rs` validates the layout first (so its `base + len` is safe), keeps modules to 1 GiB and
  inside one available run; `multiboot.rs` scans 8 KiB with bounds-checked reads. `multiboot_entry.rs` refuses a GDT that
  overlaps the kernel, a module or the info block.
* `storvsc/disk.rs`: WRITE(6/10/12/16) is answered DATA PROTECT before anything else is parsed and the backend `write` is
  never reached; READ allocates only after `bytes <= max_transfer_bytes` (8 MiB) and `bytes == data_transfer_length`; the page
  array must lie inside the packet; every CDB access is preceded by a length check. Opcodes it does not list (WRITE SAME,
  UNMAP, WRITE BUFFER) are `ILLEGAL REQUEST`, not executed.
* `chipset_host.rs`: MMIO offsets and sizes are checked before the models are called; the HPET coalesces periodic firings to one
  per timer per `sync`, so a one-tick period cannot allocate a large `Vec`; the COM1 merge cannot underflow because the bus
  UART counts dropped bytes in its total.

### F11 (Info): command line and process arguments

`std::env::args()` (`main.rs:19`) panics on a non-Unicode argument; `main.rs:63` and `:80` read the whole kernel and initrd with
`std::fs::read`, no size cap (a local user naming a huge file exhausts their own memory); `--fb-snapshot` writes with
`fs::write`, which follows a symlink and replaces an existing file (an owner decision already recorded in `AGENTS.md`);
`RunOptions` derives `Debug` and holds the `--windows-disk` `PathBuf`, so a future `{options:?}` would print the path that the
help text promises is never printed (no such print exists today; `grep` for `{options:?}` and `{:?}` over `cli.rs` and `main.rs`).
Fix, if wanted: `args_os` with a lossy message, a size cap on the two reads, a hand-written `Debug` for the disk path with a
test that the formatted `RunOptions` does not contain it.

### F12 (Info): documentation does not match the code

`AGENTS.md` (invariants, the `--windows-disk` sentence) says "its path is printed and kept nowhere"; `--help` and the code say
the path is not printed (`cli.rs:543` to `:546`, `main.rs` error text names no path). Treat the help text as right and correct
`AGENTS.md`. No `docs/threat-model*.md` exists; the guest, local-user and file-content models above could seed one.

**Update 2026-12-20 (39bc014): F12 is fixed.** `AGENTS.md` says the `--windows-disk` path is neither printed nor kept, as the help text does. F11's unbounded kernel and initramfs reads are capped (`U2` of `docs/bounds-audit-2026-12-20.md`); its other points are unchanged.


## Top five, with repro

1. **F1** relay slot pinning (Medium). Repro: `crates/hvmkit-guestlink/tests/sec_probe.rs` in the scratch copy,
   `cargo test --test sec_probe -- --nocapture --test-threads=1` from `crates/hvmkit-guestlink` with `CARGO_TARGET_DIR`
   outside the repository: `silent_guest_holds_every_slot_forever` and `local_fin_with_silent_guest_holds_slot` both pass,
   proving four unanswered connections stay live after 4 s with `timed_out == 0`, and a half-closed accepted connection stays
   live.
2. **F2** loopback port with no access control (Medium, by design): safe only while the allow-list is empty; the same test file's
   `bind_refusal_and_default_deny` shows the refusal and the default deny; add a token before any port is allowed.
3. **F3** `exit.rip + u64::from(op.length)` at `exits.rs:197` (Low): a memory exit at `rip = u64::MAX - 1` panics in a debug build.
   By reading; the add is unchecked while every sibling exit uses `next_rip`.
4. **F5** `from_file` accepts UNC paths and shares the file for writing (Low). Repro: scratch probe `probe/p.rs`;
   `\\localhost\C$\Windows\notepad.exe` reports `is_file=true len=360448`, while `NUL`, `CON`, `\\.\C:` and
   `\\.\PhysicalDrive0` are refused.
5. **F4** `ReadOnlyFile` seeks and reads on one shared handle (Low, by reading): races as soon as two backends or threads read
   at once; use positional reads.

## Method and limits

Files read in full: `hvsock_relay.rs`, `hvsock_wire.rs`, `hvsock_link.rs`, `relay.rs` (listener and pump parts),
`hvmkit-sys/src/io.rs`, `vm/string_io.rs`, `vm/exits.rs`, `storvsc/disk.rs`, `vm/config.rs` (`WindowsDisk` and
`ReadOnlyFile`), `hvmkit/src/cli.rs` (flag table and path handling), `main.rs`, `synthdev/video.rs`, `synthdev/hid.rs`,
`hvmkit-netvsc` `data.rs`, `link.rs` and the data path of `responder.rs`, `hvmkit-boot` `elf.rs`, `loader.rs`,
`multiboot.rs`, the layout parts of `bootinfo.rs`, `multiboot_entry.rs` and `chipset_host.rs`. Not reviewed: the models behind the
chipset (`hvmkit-chipset`) beyond the HPET advance, `acpi.rs`, `hvmkit-vmbus` internals, the MMIO instruction decoder
`hvmkit-sys/src/mmio.rs` (it takes guest-chosen instruction bytes and is the next thing to fuzz), and `unsafe` code in
`hvmkit-sys` apart from the `GuestMemory` accessors, which are bounds-checked but copy while the guest runs (a data race in
the Rust sense, documented in their SAFETY comments). Nothing was confirmed on a real partition.

## Update 2026-12-20 (38ccf54)

The findings that stood after the first fixes are closed in `docs/security-leftovers-2026-12-20.md` (3a7dbdd): **F6** fixed (a `Closed` event is never evicted: a close that does not fit the event queue waits in an overflow set, and while that set is full a new open is refused with `WouldBlock` and counted in `HvSockStats::refused_close_backlog`), **F8** fixed (the COM1 counters saturate and the merge accounting uses saturating arithmetic), **F9** and **F10** reviewed with no fix needed, **F11** fixed apart from the `--fb-snapshot` symlink and replace policy, which stays an owner decision. **F2** (access control on the loopback relay) is untouched and is an owner decision. A second review is `docs/security-review-2-2026-12-20.md`. No finding was confirmed on a real partition.
