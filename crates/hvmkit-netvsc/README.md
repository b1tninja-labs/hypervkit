# hvworker-netvsc

The netvsc (synthetic network) responder of the VMBus probe channel, stages 1 to 3 of the network half of
`docs/vmbus-storage-plan.md`. It is a `hvworker_vmbus::probe::ProbeResponder`: it answers the NVSP handshake and the RNDIS
control requests of a guest's probe and carries Ethernet frames both ways through a `FrameSink` and an inject queue
(`NetvscLink`). There is no NIC, no bridge and no host network behind it. No partition, no I/O, no `unsafe`.

Its only dependency is `hvworker-vmbus`. It was `hvworker_vm::netvsc` until the extraction of `docs/organization-review.md`;
`hvworker-vm` still re-exports the crate as `hvworker_vm::netvsc`, so both paths name the same items, and
`hvworker-netport` (and so `hvworker-netpeer`) depends on this crate instead of the monitor and `hvworker-sys`.

## Layout

`nvsp.rs` and `rndis.rs` hold the wire constants, `messages.rs` the replies, `data.rs` the RNDIS data-message parser,
`responder.rs` the responder, `sink.rs` the frame sinks, `link.rs` the host-side inject handle and `stats.rs` the counters.

## Tests

`cargo test -p hvworker-netvsc`: the unit tests in `src/tests.rs`. The tests that run a real guest are in
`crates/hvworker-vm/tests/netvsc_linux.rs` and are `#[ignore]`d.
