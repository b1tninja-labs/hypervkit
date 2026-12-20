# Plan: Ethernet devices for hvworker guests

Written 2026-12-19. A research and planning note. Nothing was run: no partition, no VM, no ignored test, no download, no
build, no commit. It adds this one file. It reads `crates/hvworker-virtio/src/net.rs`, `crates/hvworker-vm/src/netvsc.rs`,
`crates/hvworker-vm/src/pci_host.rs`, `docs/netvsc-from-kernel-image.md`, `docs/windows-vmbus-needs.md`, `docs/layout.md` and
`docs/windows-guest-plan.md`, and the `primarysource` `virtio_*`, `tianocore_*`, `uefi_*` and `msdocs_*` tools.

Labels: `sourced (<where>)` means read on 2026-12-19 in the named file or through the named tool; `unconfirmed` means no source
read for this note says it (a recollection is unconfirmed); `chosen` means a limit this project picks and does not observe.
Section 7 lists every claim with its label.

**Not available yet.** An `ethernet` research session is building `nicdocs` and `nicsrc` collections for `primarysource`.
`primarysource_collections` on 2026-12-19 lists 37 served collections and neither of those two, so nothing here cites them.
Section 6 says what they would add. `netvsc stage 3, in progress` is a frame path being written by another agent in
`crates/hvworker-vm/src/netvsc.rs`; this note does not duplicate it and does not edit that file.

## 1. What exists today

| Piece | State | Where |
|---|---|---|
| virtio-net device model | Device ID 1, receive queue 0 and transmit queue 1, no control queue, no multiqueue, no `MRG_RXBUF`; offers `VIRTIO_NET_F_MAC` and `VIRTIO_NET_F_STATUS`; 12-byte header both ways; `MAX_FRAME` 65589 on both sides. Unit-tested and driven by the `net_driver` tests (15) | `crates/hvworker-virtio/src/net.rs`, `docs/layout.md` |
| Host side of virtio-net | the `NetBackend` trait (`transmit(&[u8])`, `poll_receive() -> Option<Vec<u8>>`), polled only while the guest has a receive buffer; implementations are `LoopbackBackend` and `EchoBackend`, both in memory | `net.rs` |
| virtio over PCI | `VirtioPciDevice` plus the `hvworker-pci` bus (ECAM, BARs, MSI-X). `PciHost` can place a console, a net device and a balloon; the net device uses `EchoBackend` and the fixed MAC `NET_MAC` (`02:00:00:00:00:01`); `--net` on the command line enables it | `crates/hvworker-vm/src/pci_host.rs`, `crates/hvworker/src/cli.rs` |
| What a real guest has shown | The virtio console over PCI was attached to a real Linux guest (`dev.virtio.attach` is `[ok]`). The net device has two ignored guest tests (`pci_net_and_balloon_bind`, `pci_net_carries_a_raw_frame_and_echoes_it`) in `crates/hvworker-vm/tests/linux.rs`; this note did not run them, so it makes no claim about their last result | `ROADMAP.md`, `tests/linux.rs` |
| netvsc stage 1 and 2 | A probe responder: NVSP handshake, receive and send buffer registration, and the RNDIS control exchange (INITIALIZE, nine queries, offload SET, packet-filter SET) through bounded `ProbeMemory`. It is library-only, answers the guest's probe, **has no frame path and no host network backend**, and was observed against one Linux kernel (6.6.87.2, WSL2 image) | `crates/hvworker-vm/src/netvsc.rs`, `docs/netvsc-from-kernel-image.md` sections 5 and 10 |
| netvsc stage 3 | in progress (another agent): RNDIS PACKET in both directions. After interface up the Linux guest was observed sending `SEND_RNDIS_PKT` frames (inband, channel type 0) that the responder only completes | `netvsc.rs` docs, `docs/netvsc-from-kernel-image.md` section 10 |
| Host network backend | **none.** No code opens a socket, a tap or a switch. The only backends are in memory | grep of `crates/` |
| Windows guest | `docs/windows-vmbus-needs.md` found nothing in the catalogue about what a Windows guest does on any hvworker interface; a network is not needed to install or boot Windows (the plan's own engineering inference) | `windows-vmbus-needs.md` section 4.4 |

The NIC model and the host backend are independent layers, and the design keeps them so: both the virtio-net device and the
netvsc responder should talk to the same backend interface, a pair of bounded frame queues (section 3.4).

## 2. Safety envelope (applies to every option below)

1. No option touches a host network adapter: no promiscuous capture on a physical NIC, no bridge, no change to an existing
   Hyper-V virtual switch, no WinNAT or HNS network created, changed or removed, no firewall rule, no service restart.
2. No option needs elevation or a new driver. A design that turns out to need either is refused and reported, not worked
   around. Do not install a TAP driver, Npcap, WinDivert or similar.
3. Guest traffic never leaves the process unless the owner has said so in chat for that run. The default backends are
   (a) loopback or echo, and (b) an in-process switch between two guest NICs. Outbound access (the user-mode NAT of 3.3) is a
   separate opt-in with an allow-list of destinations.
4. Running a partition still needs the owner's word in chat (AGENTS.md, `PLAN.md` D3). The approved envelope today is one
   partition at a time, 2 vCPUs, 256 MiB, 60 s, **no disk or network**; every milestone below that boots a guest with a NIC, and
   M5 which needs two partitions, needs the owner to widen it first.
5. Other people's VMs run on the development host. A backend only ever references frames of partitions this process created.

## 3. Host network backend options

### 3.1 Option A, in-process userspace switch between two partitions (recommended first)

A `Switch` object in a new pure crate (or a module of `hvworker-virtio`) holds N ports, each a pair of bounded queues. A port
is handed to a NIC model as its `NetBackend`. Forwarding: learn source MAC per port (bounded table), unicast to the learned
port, flood broadcast and unknown unicast to the other ports, never back to the ingress port. No dependency on Windows
networking at all, so no admin question arises. It is the only option that needs nothing unconfirmed. Cost: two partitions in
one process (whether `PLAN.md` allows that is unconfirmed; the approved envelope says one partition at a time) or one
partition plus a host-side test peer (see 3.2).

### 3.2 Option B, in-process loopback with a protocol peer

One partition, one port, and a small host-side peer in Rust that answers ARP, ICMP echo and optionally DHCP and DNS-less UDP
echo. It proves the whole frame path inside the approved one-partition envelope and is the natural done-criterion for the
netvsc and virtio-net frame paths. It is not a general network.

### 3.3 Option C, user-mode NAT (no TAP)

The backend terminates the guest's TCP and UDP flows itself (a user-space TCP/IP stack on the guest side, ordinary host sockets
on the other), as slirp-style emulators do. On Windows, ordinary outbound sockets need no administrator rights: **unconfirmed**
(a recollection, no source read). It needs a TCP/IP implementation: writing one is large, and adding a crate for it is a
dependency decision (AGENTS.md: say why in the commit message; owner's call). Safety additions: an allow-list of destination
addresses and ports, a cap on concurrent flows (chosen, section 5), a refusal of the host's own loopback and link-local
ranges by default, no listening sockets. Deferred past M5.

### 3.4 Option D, Windows Host Networking Service (HNS) or WinNAT

Whether a non-elevated process can create or attach to an HNS network or a WinNAT, and whether doing so would touch an
existing switch or NAT, is **unconfirmed**. The catalogue's `msdocs` pages that matched (`hyperv-create-vm`,
`hyperv-add-vmnetworkadapter`) describe attaching a Hyper-V VM's adapter to a virtual switch, which is the Hyper-V product and
not hvworker's partition (a WHP partition has no `Msvm_*` object); they say nothing about HNS or WinNAT. Not planned. If the
owner wants it, the first step is a read-only research note with a cited source, then a decision about admin rights.

### 3.5 Shared backend interface

Both NIC models adapt to one frame interface so that an option can be swapped without touching a device:

- `transmit(&[u8])` from the guest (already `NetBackend::transmit`), and `poll_receive()` only when the guest has a buffer
  (already the contract in `net.rs`). The netvsc responder needs the same two verbs but its receive side is slot-limited by the
  16-section ring of `RECV_SECTION_RING`; a backend frame that has no section waits in the port queue, never dropped silently
  (counter on overflow, section 5).

## 4. Guest-visible NIC models

| Model | Linux guest | Windows guest | Why offered | Cost |
|---|---|---|---|---|
| virtio-net (PCI, modern) | driver in the mainline kernel (`virtio_net`): **unconfirmed** in this note (the WSL2 image was not checked for it; the image's `.config` was not read) | needs a virtio-win-style driver, a **download** from outside this repository: not done here (`docs/windows-guest-plan.md` section 6 says external download). Whether Windows ships one inbox: unconfirmed | Already written, tested against a driver model, attached to the PCI host. Specification read through tools. Fewest unknown facts | the owner downloads a driver for a Windows guest |
| netvsc (VMBus, NVSP and RNDIS) | `hv_netvsc` is in the WSL2 image the project reads and its probe was driven by the responder, sourced `docs/netvsc-from-kernel-image.md` | Windows integration drivers inbox: **unconfirmed**. What a Windows guest sends is unconfirmed (`windows-vmbus-needs.md` G3, G5) | The guest already has the driver; no download for Linux. Matches the Hyper-V Generation 2 network device `[msdocs:hyperv-generation§whats-the-difference-in-device-support]` | needs stage 3; protocol facts are from one kernel build; `MS-RNDIS` is not in the catalogue |
| Legacy fallback (e1000/e1000e or RTL8139) | inbox in Linux: unconfirmed | inbox in Windows: **unconfirmed** | A guest with no virtio and no VMBus enlightenment (a firmware network stack or an installer) needs a NIC with a driver already present | a second register-level device model with **no source in the catalogue**; the register map would come from the vendor datasheet, not yet fetched. Last priority |

Recommendation: virtio-net first (M1 to M3), netvsc second (rides on stage 3), legacy only if a use case (UEFI PXE of 6, a
Windows installer with no driver) is shown to need it. The MAC is locally administered and unicast (`NET_MAC`); a per-guest
MAC must stay locally administered, unicast and unique within a switch (M5 checks it).

Facts from the specification, read through `virtio_*` on 2026-12-19: the virtio network device has Device ID 1 and PCI
Device ID 0x1041 (transitional 0x1000) `[virtio:virtio-1.4§4.1.2.1]`; the feature bits are in `[virtio:virtio-1.4§5.1.3]`;
with `VIRTIO_NET_F_MAC` the configuration `mac` is the device's address `[virtio:virtio-1.4§5.1.5]`.

## 5. Staged milestones

Every milestone names the machinery it reuses and a check that can fail. A check that cannot fail is not a test: break the code
once, watch it fail, revert (AGENTS.md).

| # | Milestone | Reuses | Done when |
|---|---|---|---|
| M0 | `Switch` and `Port` (Option A), pure, no partition | `NetBackend` trait, `LoopbackBackend` shape | unit tests: a frame from port 1 reaches port 2 only; a broadcast reaches every port but the ingress; an unknown unicast floods; a learned unicast does not; the MAC table never exceeds its cap and every eviction increments a counter; a frame shorter than `MIN_FRAME` (14) or longer than `MAX_FRAME` is counted and dropped. A deliberately broken learning rule makes one of them fail |
| M1 | Protocol peer (Option B): ARP reply, ICMP echo reply | M0 port, `EchoBackend`'s test shape | test builds an ARP request and an ICMP echo as bytes and gets a well-formed reply; a malformed IPv4 header length is dropped and counted. No guest needed |
| M2 | virtio-net on a `Switch` port, driver-model test | `hvworker-virtio` `net_driver` tests, `PciHost` | driver test sends a frame through the device model and reads it from the peer; a frame bigger than the receive buffer is refused and counted, not truncated silently |
| M3 | Real Linux guest, one partition, virtio-net with the M1 peer | `--net`, `tests/linux.rs` net tests | **needs the owner's word and a network-enabled envelope.** the guest's `ip link` shows the MAC; a ping to the peer's address gets a reply; `RunReport` counters show frames in and out. Not run by this note |
| M4 | netvsc data path with the M1 peer | netvsc stage 3, in progress; the RNDIS control layer of stages 1 and 2; `ProbeMemory` | needs stage 3 landed first. The guest's `SEND_RNDIS_PKT` data frame (channel type 0, send-buffer section) reaches the peer; a reply is delivered through the receive buffer and completed; same ping as M3 |
| M5 | Two partitions, one switch (Option A) | M0, M2 or M4 per guest | **owner widens the envelope to two partitions.** guest A pings guest B through the switch with no host NIC involved. Not run by this note |
| M6 | Windows NIC | virtio-net plus an external driver, or netvsc | needs an owner decision on downloading a driver; no done-criterion until a source says what Windows sends |
| M7 | Legacy NIC | none yet | only if a use case is shown; needs a fetched datasheet |
| M8 | User-mode NAT (Option C) | M0 port | needs an owner decision on a TCP/IP dependency; a flow-cap and allow-list test |

Bounds and caps (chosen by the host, not observed; matching AGENTS.md; a new cap gets a `RunReport` counter and a test that
fails first; nothing guest-controlled is dropped silently):

- Frame length: at least `MIN_FRAME` (14) and at most `MAX_FRAME` (65589) in either direction, as `net.rs` already enforces;
  the switch applies the same range before it queues. For netvsc, a RNDIS PACKET length, `data_offset`, `data_len`, `oob_len`
  and per-packet-info length must each be checked against the bytes the ranges actually hold before use (fields are listed in
  `docs/netvsc-from-kernel-image.md` section 6) and against `RECV_SECTION_SIZE` (1728) for frames the host delivers.
- Queue depth per port: **chosen** 256 frames and 1 MiB of bytes, whichever is hit first; overflow drops the newest frame and
  increments `port_overflow`, never the oldest silently.
- MAC learning table: **chosen** 256 entries per switch; overflow stops learning (floods) and increments `mac_table_full`.
- Descriptors per virtio chain and chain length: stay within the existing queue-size cap (`QUEUE_SIZE_MAX`) and the existing
  `Queue` bounds; layouts that wrap the address space are already refused at enable time.
- Frames the peer or the NAT may emit per poll: **chosen** 64 per poll, so a guest cannot make one poll unbounded.
- NAT flows (M8): **chosen** 64 concurrent, idle timeout 30 s, no listeners.
- netvsc stage 3 keeps the existing caps: 8 ranges of 3 pages, 8 KiB of request, 16 receive sections, per-poll memory budget
  16 MiB and 1024 operations.

## 6. UEFI and PXE boot, and what the catalogue would add

- A firmware network boot needs a NIC the firmware has a driver for. The OVMF runtime configuration pages in the catalogue say
  OVMF can switch IPv4 PXE (default enabled) and the edk2 virtio-net driver (default enabled) from the host
  `[tianocore:edk2/ovmfpkg/runtime_config@556dcfb466e9§1.6]`, `[...§1.8]`. That is the only sourced statement that a UEFI image
  of this family carries a virtio-net driver; it describes a QEMU-fronted configuration channel (`fw_cfg`) that hvworker does
  not provide (`docs/windows-guest-plan.md` section 2). Whether a given image contains the driver: unconfirmed.
- UEFI defines the network interface identifier protocol and a PXE base-code / network-boot section
  `[uefi:uefi-2.11§24.2.1]`, `[uefi:uefi-2.11§24.3.18]` (titles read; the text was not read for this note, so the protocol
  behaviour is unconfirmed).
- Firmware on a VMBus-only machine would need its own netvsc driver; no catalogue source says that Hyper-V's firmware has one
  (`windows-vmbus-needs.md`). Consequently a PXE boot needs the virtio-net path (M2) and a firmware that carries its driver,
  which is outside M0 to M5. A UEFI guest is itself stage U of `docs/windows-guest-plan.md` and is not built.
- The DHCP, TFTP and BOOTP behaviour for a boot server would be implemented in the M1 peer. The RFC facts for those come from
  `rfc_*` (not read here); no RFC number is given in this note.
- What `nicdocs` and `nicsrc` (not yet available) would add, if they carry what their names suggest, which is unconfirmed:
  NIC datasheets and register maps for the legacy fallback (M7); Ethernet framing and the IEEE 802 facts (MAC address bits,
  minimum and maximum frame length) that this note takes from the repository's own comments; and driver sources for the Linux
  `virtio_net` and `hv_netvsc` drivers, which would let the netvsc per-packet-information layout (an open gap, section 9 item 6
  of `docs/netvsc-from-kernel-image.md`) and the RNDIS OID names be sourced instead of "the author's". The `ieee802_*` tools are
  served today and were not searched for this note.

## 7. Claim table

| # | Claim | Label |
|---|---|---|
| 1 | virtio-net model: queues 0/1, no control queue, no MRG_RXBUF, offers MAC and STATUS, 12-byte header | sourced (`crates/hvworker-virtio/src/net.rs` module comment; spec refs in it) |
| 2 | Device ID 1, PCI Device ID 0x1041, transitional 0x1000 | sourced (`virtio_search`: virtio-1.4§4.1.2.1) |
| 3 | With `VIRTIO_NET_F_MAC` the config `mac` is the device address | sourced (virtio-1.4§5.1.5) |
| 4 | `MAX_FRAME` 65589 and `MIN_FRAME` 14 | sourced (`net.rs` constants citing virtio-1.4§5.1.9.3) |
| 5 | Backends are in memory only; no host network backend exists | sourced (`net.rs`, `pci_host.rs`, grep of `crates/`) |
| 6 | `PciHost` net device uses `EchoBackend` and `NET_MAC`; `--net` flag exists | sourced (`pci_host.rs`, `cli.rs`) |
| 7 | Net device has two ignored guest tests | sourced (`tests/linux.rs`); their last result: unconfirmed |
| 8 | netvsc stage 1 and 2 answer handshake and RNDIS control only, no frame path | sourced (`netvsc.rs` module comment, `layout.md`) |
| 9 | netvsc facts hold for one kernel build (6.6.87.2) | sourced (`docs/netvsc-from-kernel-image.md` section 9 item 9) |
| 10 | After interface up the Linux guest sends data frames as type-6 `SEND_RNDIS_PKT` | sourced (netvsc note section 10, observed) |
| 11 | Contents of the guest-to-host send-buffer section | unconfirmed (netvsc note section 10) |
| 12 | netvsc stage 3 is in progress by another agent | sourced (the task brief); not read from code |
| 13 | `hv_netvsc` driver is in the WSL2 kernel image | sourced (netvsc note section 1) |
| 14 | Linux `virtio_net` driver is inbox in a given guest kernel | unconfirmed |
| 15 | Windows needs a downloaded virtio driver | sourced only as an external-download note in `docs/windows-guest-plan.md` section 6; that Windows lacks an inbox one: unconfirmed |
| 16 | Windows inbox integration drivers bind a netvsc responder | unconfirmed |
| 17 | Gen2 VMs use a synthetic network adapter | sourced (`msdocs:hyperv-generation§whats-the-difference-in-device-support`, via `windows-vmbus-needs.md` 4.4) |
| 18 | Windows inbox support for e1000, e1000e or RTL8139; Linux inbox support for them | unconfirmed |
| 19 | Non-elevated Winsock outbound sockets work without admin | unconfirmed |
| 20 | A non-elevated process can use HNS or WinNAT; effect on existing switches or NATs | unconfirmed |
| 21 | `hyperv-add-vmnetworkadapter` attaches a Hyper-V VM adapter to a virtual switch (not a WHP partition) | sourced (`msdocs_search` hit, hyperv-add-vmnetworkadapter§-switchname); that a WHP partition cannot use it: unconfirmed (my inference) |
| 22 | OVMF can switch IPv4 PXE and the virtio-net driver on or off; both default on | sourced (tianocore runtime_config§1.6, §1.8) |
| 23 | A given UEFI image contains the virtio-net driver | unconfirmed |
| 24 | UEFI has a network interface identifier protocol and a netboot section | sourced for the titles only (`uefi_search`: uefi-2.11§24.2.1, §24.3.18); behaviour unconfirmed |
| 25 | `nicdocs` and `nicsrc` collections are not served yet | sourced (`primarysource_collections`, 2026-12-19) |
| 26 | Caps in section 5 (256 frames, 1 MiB, 256 MAC entries, 64 per poll, 64 flows, 30 s) | chosen (not observed) |
| 27 | Existing caps (8 ranges, 3 pages, 8 KiB, 16 sections, 16 MiB and 1024 per poll) | sourced (`netvsc.rs`, `AGENTS.md`) |
| 28 | The approved envelope has no network and one partition; M3 and M5 need it widened | sourced (`AGENTS.md`) |
| 29 | `PLAN.md` approval of two partitions in one process | unconfirmed (not read) |
| 30 | User-mode NAT needs a TCP/IP implementation or a new dependency | unconfirmed (design judgement) |
| 31 | The `ieee802_*` tools hold the frame-length and MAC-bit facts | unconfirmed (not searched) |

## 8. Switch crate

`crates/hvworker-netswitch` implements milestone M0 (option A, section 3.1) as a pure library; its README has the API and the
bounds table. Status measured 2026-12-19 on this tree: 21 unit tests and 3 fixed-seed property tests pass, `cargo clippy
-p hvworker-netswitch --all-targets -- -D warnings` is clean. Nothing uses it yet: no NIC model is wired to it and no
partition has run with it.

Decisions that differ from or refine section 5:

- MAC table overflow **evicts** (expired entries first, then the smallest `last_seen`) instead of "stops learning (floods)
  and increments `mac_table_full`"; the counters are `aged` and `evicted`. Rationale: a stale-first rule keeps active guests
  switched when a flooder fills the table with random sources. Say if the owner prefers the original rule.
- Queue overflow counters are named `queue_full` (ingress) and `egress_full` (receiver), not `port_overflow`.
- The 64-per-poll budget counts ingress frames processed, served one per port in rotating order; a flood of one frame to
  seven ports can therefore produce up to 448 deliveries from one poll.
- Per-port egress queue (256 frames, 1 MiB) is the "frame waits in the port queue" of section 3.5; whether the netvsc 16-section
  receive ring drains it is the netvsc stage-3 agent's concern, not the switch's.
- M0's "a deliberately broken learning rule makes one test fail": checked once by making the same-port filter never match;
  `frame_is_never_echoed_to_ingress` failed, then the change was reverted.

Not done: the guest-facing adapters (M2, M4), the protocol peer (M1), any locally-administered-MAC uniqueness check (M5).

## 9. virtio-net review fixes

A read-only review of the virtio-net path found no guest-to-host-memory escape; it found denial-of-service and
conformance issues. What was changed, in `hvworker-virtio` and `hvworker-vm::pci_host`, each with a test that fails
when the fix is disabled (done by hand once, 2026-12-19, and restored):

| # | Change | Counter in the net device report | Tests |
|---|---|---|---|
| 1 | `EchoBackend::seen` keeps the most recent 64 frames (`MAX_SEEN_FRAMES`, evictions in `seen_evicted`); the echo and loopback queues hold at most 256 frames and 4 MiB of what the guest sends (`MAX_BACKEND_QUEUE_*`), the rest is dropped and counted. `PciHost::net_frames` therefore reports at most 64 frames. The host's own `LoopbackBackend::inject` is not capped. | `dropped_tx_backend` | `net::tests::echo_*`, `net::tests::loopback_queue_is_bounded_*`, `a_guest_that_sends_without_end_*` (net_driver, pci_host) |
| 2 | Each transmit or receive service call handles at most one queue's worth of chains (receive: loop iterations, dropped frames included). `Served::more_work` is set only when work is verifiably left; the transport keeps it (`VirtioPciDevice::more_work`, cleared at the start of `pump`) and `PciHost` pumps a device again, up to `MAX_PUMP_ROUNDS` = 4 times per pump. | `work_left_over` | `net::tests::a_transmit_call_*`, `a_receive_call_*`, `a_backend_that_only_makes_runts_*`, `with_nothing_left_*`, `the_transport_remembers_*` |
| 3 | Queues are built at DRIVER_OK from `MmioDevice::accepted_features` (the driver's bits only once FEATURES_OK is set); the configuration space is read through the same value. | | `a_queue_enabled_before_features_ok_*`, `config_does_not_show_a_feature_*`, `a_feature_set_the_device_refused_*`, `features_written_after_features_ok_or_driver_ok_*` |
| 4 | `Queue::push_used`: once the used index is written the buffer is returned for good; a failure of the `avail_event` store or the `used_event` / flags load gives `Ok(true)` and `Queue::faulted`, which the transport turns into DEVICE_NEEDS_RESET. The old `Err` hid a returned buffer, lost the notification and left `received` and the stash inconsistent. A test that pinned the old `Err` (`a_used_ring_at_the_top_of_the_address_space_is_an_error_not_a_panic`, its second and third case) was changed to the new result; its first case (the element itself wraps) is unchanged. | `resets_requested` | `queue::tests::a_failed_*`, `net::tests::a_failed_avail_event_store_*`, `pci_host::tests::*_ends_the_ram_before_*` |
| 5 | `NetBackend::reset` (default nothing) is called from the device reset; the echo and loopback queues are emptied, the echo record is kept. | | `net::tests::a_device_reset_drops_*`, `a_reset_drops_the_frames_*`, `an_echo_peer_forgets_*`, `pci_host::tests::a_device_reset_drops_*` |
| 6 | Counters in the report: `rejected_tx` (a refused transmit chain), `resets_requested` (every DEVICE_NEEDS_RESET, including a faulted queue), `queue_enable_zero_ignored`. | `rejected_tx`, `resets_requested`, `queue_enable_zero_ignored` | `net::tests::every_refused_transmit_chain_is_counted`, `counters_say_how_often_*` |
| 7 | An acquire fence after the available index is read in `Queue::pop`; a release fence between the used element and the used index in `push_used`. The order is observable only through a unit-test trace. | | `queue::tests::pop_fences_after_*` |
| 9 | A write to `queue_enable` with bit 0 clear is ignored and counted (the driver must not write it, per the review's citation of virtio-1.4 4.1.4.3.2, not re-read here; RING_RESET is not offered). | `queue_enable_zero_ignored` | `a_write_of_zero_to_queue_enable_*`, `pci_host::tests::a_zero_written_*` |

Boundary tests added: `MAX_FRAME` and `MAX_FRAME + 1`, `HDR_LEN + MIN_FRAME` and one byte less, in both directions
(`frames_of_exactly_the_largest_and_smallest_size_*`); a header split over three descriptors in both directions; an
indirect-only transmit chain; a zero-length first descriptor (pinned as accepted: the chain is read as one byte
stream); a descriptor table, an available ring and a used ring ending where RAM ends, through `PciHost`.

Not changed, an owner decision (finding 8): `MAX_FRAME` is still 65 589, the largest GSO packet, although no offload
is offered; capping the transmit side near 1 518 bytes would refuse frames the specification lets a driver send, so
it is left for the owner. The MMIO transport (`mmio.rs` users such as `rng.rs`) still builds a queue at `QueueReady`
and is not part of this change.

## 10. Switch wiring

Written 2026-12-19. `crates/hvworker-netport` connects the section 8 switch to both NIC models with **no partition**; nothing in
it starts a guest, and the command line is unchanged (`--net` still means `EchoBackend`). `PciHost` does not use it yet.

**Why a new crate.** `hvworker-netswitch` stays pure with no dependencies. The adapters need `hvworker_virtio::net::NetBackend`
and `hvworker_vm::netvsc::FrameSink`; putting them in the switch crate would make it depend on the device crates, and
putting them in `hvworker-virtio` or `hvworker-vm` would make the NIC models depend on the switch. `hvworker-netport` sits above
all three, so no cycle can form and either device crate can drop it without touching the switch.

**API (what exists).**

- `SwitchHandle` (shared `Switch`): `attach() -> SwitchPort`, `pump(now, budget) -> PumpReport`, counters, `lookup`,
  `queued_bytes`, `tick_regressions`. The tick is the caller's counter. A tick below the last one is run at the last one and
  counted, so MAC ageing cannot be rewound.
- `SwitchPort`: `send`, `take`, `pending`, `ingress_pending`, `switch_counters`, `stats` (`PortStats`: `tx_frames`,
  `tx_refused`, `rx_frames`, `flushed`, `resets`, `rx_deferred`, `inject_refused`), `reset`. Dropping the last clone detaches the
  port (queued frames and learned addresses go).
- `SwitchBackend`: `NetBackend` for virtio-net. `transmit` is `send`; `poll_receive` is `take`, so the receive queue is the
  port's own bounded egress queue (256 frames, 1 MiB) and nothing is copied twice; `reset` flushes it; `dropped_tx` is
  `tx_refused`.
- `NetvscPort` (`sink()`, `deliver(budget)`, `reset()`), `SwitchSink` (`FrameSink`): guest frames go to the switch;
  `deliver` moves frames from the port into `NetvscLink::inject_frame`.
- `Pump`: `pump(now, budget)` runs `Switch::poll` and then `deliver` for each registered netvsc port. virtio ports need no move.

**One addition outside the new crate:** `NetvscLink::pop_injected` in `crates/hvworker-vm/src/netvsc.rs` (11 lines): takes back
the oldest frame still waiting for the guest. It is how a reset empties the inject queue and how the tests stand in for the
guest. It changes no existing behaviour.

**Bounds.** All the switch's (**chosen**, section 5). Two interactions are new:

- The switch takes 14..=9014 byte frames; virtio-net may send up to 65 589. A larger frame is refused by the switch and counted
  (`dropped_oversize`, `PortStats::tx_refused`, `NetDevice::dropped_tx_backend`).
- A netvsc receive section holds 1684 bytes of frame (`MAX_INJECT_FRAME`). A switched frame above that is **dropped and counted**
  in `PortStats::inject_refused`; the guest's MTU would have to stay at 1500 (or the section size grow) for this to be rare.
  With 64 frames already waiting (`MAX_INJECT_QUEUE`) `deliver` stops and leaves the frame on the port, where the switch
  bounds it (`egress_full`) and `rx_deferred` counts the stop, so nothing is lost silently.

**Tests (no guest, all in memory).** `tests/switch_virtio.rs` (9): broadcast reaches the others and not the sender, unicast reply
reaches only the asker and learning shows in `lookup` and counters; a frame to one's own learned address is filtered; order of
16 frames; refused frames counted on port, device and switch (oversize, group-bit source, the 9014-byte maximum accepted);
a flooding port: ingress refused beyond 256 (`queue_full`), another port is served within two frames at budget 2, a port that
never reads fills at 256 with `egress_full` counted and `queued_bytes` within `TOTAL_MEMORY_CAP`; reset flushes and counts;
drop detaches and forgets the address; a stale entry floods, a backwards tick is counted; the pump budget. `tests/switch_netvsc.rs`
(6): virtio and netvsc both directions with no echo and no flood after learning; the inject queue stops at 64, keeps order
across 100 frames and drops none; an over-section frame is refused and counted and the next arrives; a session reset empties
port and queue; detach; two netvsc ports under a flood. The virtio tests use a copy of the `net_driver.rs` harness
(`tests/common/driver.rs`). The netvsc side is simulated at the two seams of the responder (the sink and the inject queue); the
responder's own framing is tested in `hvworker-vm`. One mutation was tried (`SwitchBackend::reset` doing nothing): the reset test
failed; restored.

**Not done / before a real two-guest run.**

1. **OWNER QUESTION:** are two partitions in one process allowed? The approved envelope is one partition at a time, no network
   (`AGENTS.md`); M5 needs it widened. Not tested and not assumed.
2. The monitor must own one `SwitchHandle`, attach a port per device, and call `Pump::pump` with a counter it increments (for
   example once per poll round); it must also call `NetvscPort::reset` when the guest re-INITs. None of this is wired.
3. `PciHost` builds its net device with `EchoBackend`; a `NetDevice<SwitchBackend>` needs an option there and a CLI flag (not
   done on purpose).
4. Locks: each port operation takes the switch mutex. The monitor thread that polls a device while another pumps is fine, but a
   two-partition run has two vCPU threads on one mutex; contention was not measured.
5. A unique, locally administered MAC per guest (M5) is not checked by the wiring.
6. M1 (the protocol peer) is not built; a peer would be one more port.

## 11. Protocol peer

Written 2026-12-19. `crates/hvworker-netpeer` is milestone M1 (section 5, option B of 3.2) as a pure library on top of the
section 10 wiring: a `Peer` is one more `SwitchPort`. No partition, no socket, no logging; the caller supplies the time in
seconds. API, protocol table with RFC refs, bounds and counters are in `crates/hvworker-netpeer/README.md`.

What it answers: ARP requests for its address (RFC 826), ICMPv4 echo (RFC 792, checksums verified, payload cap 1472, an
oversize request is dropped and counted, never truncated), and a minimal DHCPv4 server (RFC 2131, RFC 2132: DISCOVER to OFFER,
REQUEST to ACK, NAK or silence, one pool of at most 16 addresses in the peer's /24, options 53, 54, 51, 1, 3). Facts were read
through `rfc_*` on 2026-12-19; ethertypes and the ICMP protocol number through `iana_lookup`.

Decisions that go beyond the plan text: 64 frames per poll (the plan's figure) with the rest left in the port's bounded queue
(`polls_limited`); an unrequested offer is held 60 s (**chosen**; RFC 2131 4.3.2 leaves the timeout to the implementation); the
client key is `chaddr` and it must equal the Ethernet source; the ARP sender hardware address must equal the Ethernet source;
every frame ends in exactly one reply counter or one drop counter (tested). ICMPv6 was not built (future).

Tests (2026-12-19, `cargo test -p hvworker-netpeer`): 21 unit tests and 2 end-to-end tests through `hvworker-netport` with the
virtio-net test driver (ARP exchange; DHCP DISCOVER, OFFER, REQUEST, ACK, then a ping to the peer), including exact-byte ARP
reply, OFFER and ACK, wrong checksums, truncated and inconsistent headers, lease reuse, the 17th client, lease expiry and offer
expiry on the injected clock, the 64-frame limit, and three fixed-seed xorshift fuzz tests (random frames, mutated and truncated
valid frames, random DHCP option areas under valid checksums). One mutation was tried (ICMP checksum check disabled):
`a_wrong_icmp_or_ip_checksum_is_dropped` failed; restored. Nothing here ran a guest, so the peer has not answered a real Linux
guest's ARP, DHCP client or ping: that is M3 and needs the owner's word.

## 12. Switch review fixes

Written 2026-12-19 after a read-only review of `hvworker-netswitch`, `hvworker-netport` and the netvsc inject queue. Every
bound below is **chosen**, none observed. Each fix has a test that was shown to fail with the fix disabled by hand (a one-line
mutation, restored); the check was run with `cargo test` over the three net crates and `-p hvworker-vm --lib netvsc`.

| # | Finding | Change | Counter | Tests (all fail with the change disabled unless noted) |
|---|---|---|---|---|
| 1 | A port could steal another's learned address | **Move hold-down** (`DEFAULT_MOVE_HOLD_TICKS` = 10, `Switch::set_move_hold_ticks`, 0 turns it off): an entry refreshed on one port less than 10 ticks ago is not moved to another; the frame is still forwarded, the entry is not refreshed. Chosen over a bound MAC set because it needs no per-attach configuration and keeps every existing flow; it does not stop a thief that waits for the owner to go quiet for 10 ticks, nor one that wins the race to a new address (a bound set would; not built). | `move_refused` | `a_port_cannot_steal_an_address_another_port_refreshed_recently`, `a_move_is_allowed_once_the_hold_down_has_passed_or_is_switched_off` |
| 2 | One port could evict every other port's entries | Per-port quota `PORT_MAC_QUOTA` = 32 (8 x 32 = the 256 cap); over quota a port evicts its own oldest entry. The global cap and its expired-first rule are unchanged. | `quota_evicted` (switch) | `one_port_cannot_evict_another_ports_entries`, `over_quota_a_port_evicts_its_own_oldest_entry` |
| 3 | `originate` read the front frame, then popped later; a reset in between dropped a frame nobody read | `NetvscLink` has an epoch bumped by `pop_injected`; the responder claims the front frame only if the epoch is unchanged (`pop_claimed`) and otherwise discards its copy. `NetvscLink::popped()` added. | `popped` | `a_reset_between_the_responders_read_and_pop_does_not_cost_the_next_frame` (fails without the epoch check), `concurrent_responder_pops_and_resets_account_for_every_frame_exactly_once` (a regression net: it passed with the epoch check disabled on the runs made, the race window is narrow) |
| 4 | `deliver` and `reset` could interleave between taking a frame and injecting it | A per-port delivery lock held across both; a reset waits for a delivery in flight. This is a lock, not the epoch the review suggested: a frame taken before a reset cannot exist after it, so there is nothing to drop and count. | | `a_delivery_holds_the_port_delivery_lock_between_taking_and_injecting` (deterministic: a hook asserts `try_lock` would block), `a_reset_never_lets_a_frame_from_before_it_reach_the_guest_after_it` and `two_concurrent_deliveries_lose_nothing_and_keep_the_order` (thread stress, barrier-started, fixed counts, no sleeps; they did **not** fail when the lock was replaced by a private one, so they are nets, not proof) |
| 5 | A `QueueFull` from a concurrent injector counted the frame as `inject_refused` and lost it | `deliver` matches the refusal: `QueueFull` keeps the frame in a per-port deferred slot, delivered first on the next call (counted in `rx_deferred`); only a size refusal drops. `reset` also clears the slot. | `rx_deferred` | `a_frame_refused_because_the_queue_filled_meanwhile_is_kept_in_order_not_lost`, `a_reset_drops_the_kept_frame_too` |
| 6 | A broadcast flood could fill an egress queue against unicast | `EGRESS_GROUP_FRAMES` = 64 of the 256 for group-addressed frames (broadcast, multicast, unknown-unicast flood) per egress queue. | `storm_dropped` (receiving port) | `a_broadcast_flood_does_not_starve_unicast`, `a_flooding_port_cannot_starve_another_port_ingress_or_egress` |
| 7 | Stale `PortId` after slot reuse (ABA) | `PortId` carries a generation; every `add_port` gets a new one; `send`, `take`, counters, `remove_port` and `clear_egress` refuse an old id. `Delivery` ids and `lookup` carry the current generation. | | `a_stale_port_id_does_not_reach_the_port_that_reused_the_slot`, `a_detached_ports_stale_clone_of_its_id_cannot_send_on_the_new_port` (passes without the fix: it only checks the netport side) |
| 8 | `Pump` kept a clone of a netvsc port forever | `Pump::remove_netvsc(PortId) -> bool`. | | `removing_the_netvsc_port_from_the_pump_frees_the_slot` |
| 9 | Link-local group destinations and a zero source | Dropped at ingress and counted: destination 01-80-C2-00-00-00 to 01-80-C2-00-00-0F, and source 00-00-00-00-00-00. **Range partly unconfirmed**: IEEE 802.1Q is not imported in `primarysource` (only 802.1X-2020 and 802E-2020); 802.1X-2020 Table 11-1 (`ieee802_read` 802.1X-2020 section 11.1.1) shows 00, 03 and 0B filtered by bridges. The full 00..0F range is the implementer's reading of 802.1Q Table 8-1, implemented conservatively. | `dropped_link_local`, `dropped_zero_source` | `link_local_group_destinations_and_a_zero_source_are_dropped_and_counted` |
| 10 | Tick jumps | The first tick is taken as given; later a step above `MAX_TICK_STEP` = 2^32 is applied as that step only. A step cap was chosen over refusing, so a caller on epoch milliseconds is not locked out. | `tick_jumps` (separate from `tick_regressions`) | `the_tick_guards_count_a_regression_and_a_forward_jump_separately` |
| 11 | `reset` drained with a copy per frame under the global lock | `Switch::clear_egress(port) -> usize`. | | `clear_egress_counts_and_empties_without_touching_ingress` and every reset test |
| 12 | Lock order undocumented | Documented in the `hvworker-netport` module header: responder, then switch; delivery lock before the switch lock; link queue lock and stats lock are leaves. `NetvscLink::popped` added. | `popped` | `the_wiring_and_the_link_reconcile_after_a_run`, `a_reset_on_the_link_while_frames_are_injected_keeps_the_counts_consistent` |

**Assertions changed (honestly, each because the fix changes what the old test pinned):**

- `port_limit_is_eight_and_slots_are_reused`: a reused slot has the same index but is no longer an equal `PortId`.
- `mac_moves_between_ports`: the move now happens at tick `DEFAULT_MOVE_HOLD_TICKS` instead of tick 1 (a move at tick 1 is refused).
- `full_table_evicts_oldest_and_never_exceeds_cap`, `full_table_prefers_removing_expired_entries` and `properties::table_cap_holds_under_many_sources`:
  one or two ports cannot own 256 entries any more; they lift the quota with `set_port_mac_quota(MAC_TABLE_CAP + 1)` to reach the global cap.
- `egress_overflow_is_counted_not_silent`: sends known unicast instead of broadcast (broadcast now stops at 64).
- `poll_budget_is_capped_at_64`: drains the receiver before the last poll (its broadcasts had filled the 64 allowed).
- `switch_virtio::a_flooding_port_cannot_starve_another_port_ingress_or_egress`: the stuck receiver holds 64 broadcasts and counts `storm_dropped` (was 256 and `egress_full`).
- `hvworker-netpeer` `one_poll_takes_at_most_64_frames_and_the_rest_wait`: the 100 requests are unicast to the peer (after teaching the switch its address) because 100 broadcasts can no longer wait in one egress queue; `arp_replies` is 101 (one for the teaching request).

**Tests added without a fix of their own:** ageing boundary (`now - last_seen == age_ticks` is live; one more is not), poll budget below the port count, counter reconciliation
(`tx + filtered + egress_full + storm_dropped` equals unicast frames plus flooded frames times ports minus one; a pure flood has `tx = rx * (ports - 1)`), virtio `SwitchBackend::reset`
(`a_virtio_backend_reset_flushes_the_port_counts_it_and_keeps_what_the_guest_sent`). The ageing-boundary and budget-rotation tests were checked by mutation (`>` to `>=`, cursor never advancing).

**Not done:** a per-port bound MAC set (finding 1, alternative); the responder-side `originate` was not driven from a second thread against `reset` (only the link primitives were); nothing here ran a guest.

## 13. PciHost wiring of the switch (2026-12-19)

A virtio-net device behind `hvworker_vm::PciHost` can use `hvworker_netport::SwitchBackend` instead of the echo. The dependency points one way only: `hvworker-netport` depends on `hvworker-vm`, so `hvworker-vm` cannot name `SwitchBackend`. The host therefore takes `Option<BoxedNetBackend>` (`Box<dyn NetBackend + Send>`) in `PciHost::with_extras(&PciDevices, &PciExtras, backend)`; a backend with `PciDevices::net` false is refused (`PciHostError::BackendWithoutNet`). `PciExtras::net_mac` replaces `NET_MAC`, because two ports with one MAC would confuse the switch's learning.

* **Pumping.** The host starts no thread and keeps no handle. The caller keeps a clone of its `SwitchHandle` and runs `SwitchHandle::pump(tick, budget)` (or `Pump`) between guest accesses; `PciHost::pump` then lets the device pull `poll_receive` into receive buffers. virtio ports need no other move (section 10).
* **Record.** With a supplied backend `PciHost::net_frames()` is empty: the switch's counters and the port's `PortStats` are the record. A refusal by the switch (for example a frame over 9014 bytes) shows in the device report as `dropped_tx_backend`.
* **Tests.** `crates/hvworker-netport/tests/pci_switch.rs` runs two `PciHost` values on one switch in one thread, no partition: a broadcast one way, a learned unicast back, a frame with no receive buffer across a device reset, a frame over the switch limit. `hvworker-netport` gained a dev-dependency on `hvworker-sys` for the test's guest memory. The host-side test of a supplied backend is in `hvworker-vm` (`pci_host::tests`).
* **Not done.** `VmConfig` and the command line cannot ask for it; `vm.rs` would need to hold the `SwitchHandle`, call `pump` on its tick and pass the backend to `PciHost::with_extras`. No guest has used it.

## 14. Monitor and command-line wiring (2026-12-19)

- `VmConfig` gained `extras: PciExtras`, `net_backend: Option<NetBackendFactory>` and `net_pump: Option<NetPump>`; the monitor builds
  the host with `PciHost::with_extras(&devices, &extras, backend)`. `hvworker-vm` cannot depend on the switch crates, so the
  `hvworker` binary crate (`hvworker::netsim`) makes the `SwitchHandle`, the guest's port and the optional `Peer`, and passes the
  backend factory (a clone of the guest port) and the pump hook.
- The hook runs on the monitor's thread: once per servicing pass (`service`), once after each memory-access exit, and once after
  the processors stop. With a hook installed `next_due` adds a 50 ms poll (`NET_POLL`), so the peer is polled at least that often
  even when the guest is quiet; no thread is started. Per call: `SwitchHandle::pump(secs, 64)`, `Peer::poll(secs)` (at most 64
  frames), `pump` again, so a guest frame, the peer's answer and the delivery to the guest's queue happen in one pass.
- **Unit.** The hook gets milliseconds; the switch (age 300, hold-down 10) and the peer's leases want seconds, so the closure passes
  `millis / 1000`. Test: `netsim::tests::millisecond_ticks_do_not_age_the_peers_mac_out_after_300_ms`.
- Report: `RunReport::net_pump_calls`; the switch and peer counters are printed by the binary (`NetSim::summary`), non-zero only in
  the short report.
- Tests: the hook's tick and call counts, the 50 ms poll and an idle run's bounded call count (`vm::monitor_tests`); the peer answering
  an ARP request from a second port, a flood served in bounded batches and the ms/s unit (`hvworker::netsim`). The monitor's run loop
  and the peer are tested separately: there is no test with a partition, and none where the monitor loop drives the real peer.
- Real guest (WSL kernel, builtin-sleeper, 25 s): `pci 0000:00:03.0: [1af4:1041] type 00 class 0x020000`, `virtio-pci 0000:00:03.0:
  enabling device (0000 -> 0002)`, report `pci device net slot 3: status 0xf driver_ok_seen true ... transmitted 0, received 0`,
  `net pump: 389 calls`, 270 poll wake-ups. The console shows no network interface name; the device reached DRIVER_OK and sent
  nothing, so ARP/DHCP on a guest is unconfirmed.

## 15. Peer review fixes (2026-12-19)

A hostile-guest review of the switch, the wiring and the peer (HEAD 66a3610) found the points below. Each has a test that fails
without its fix (checked by a one-line mutation of a scratch copy; the mutation list is in the report of this change, not here).
Every cap is **chosen**, not observed.

* **Pinned MAC (HIGH).** A guest could send frames whose source was the peer's MAC; after the move hold (10 ticks) the switch moved
  the peer's entry to the guest's port, so frames meant for the peer reached the guest. `Switch::pin_mac(port, mac)` makes a static
  entry: never moved, aged or evicted by learning, at most `PORT_PIN_MAX` (4) per port, outside the 256-entry learned table and
  outside the per-port quota. A frame whose source is pinned to another port is refused at `Switch::send` (`DropReason::PinnedSource`,
  `Counters::dropped_pinned_source`, part of `dropped_total`); a frame already queued when the pin was made is dropped at forwarding
  (`SwitchCounters::pinned_late_dropped`). A refused pin (group or zero address, another port holds it, port limit) is counted in
  `SwitchCounters::pin_refused`. A pin goes with its port. `SwitchPort::pin_mac` is the wiring; `Peer::new` pins its own MAC, and a
  second peer with the same MAC is refused (`ConfigError::MacPinRefused`). Guest NIC ports pin nothing. Tests:
  `hvworker-netpeer/tests/hostile_guest.rs::guest_steals_peer_mac` (the review's probe), `a_second_peer_cannot_take_a_pinned_mac`;
  `hvworker-netswitch/tests/pinned.rs`.
* **Peer defence in depth.** The peer drops a frame whose Ethernet source is its own MAC (`drop_self_source`) or whose IPv4 source is
  its own address (`drop_ip_self_source`).
* **DHCP offer starvation (MED).** A repeat DISCOVER no longer extends an offer's hold (`OFFER_HOLD_SECS` runs from the first offer),
  and unanswered offers may hold at most half the pool (`max(1, pool_size / 2)`; `drop_dhcp_offer_cap`). Bound leases do not count
  towards the cap. One guest cycling chaddr values can still hold half the pool for 60 s at a time and no longer all of it for ever. **Partial**: the cap does not limit bound leases or new clients, so a guest that completes the exchange for many chaddr values still binds the pool; section 17 adds the per-source budget.
  Test: `dhcp_starvation_by_one_guest` (the review's probe, now asserting the victim is offered an address at 61 s),
  `unanswered_offers_hold_at_most_half_the_pool`.
* **Echo source (LOW).** An echo from 127/8, or from the network or broadcast address of the peer's /24, is not answered
  (`drop_icmp_bad_source`); the peer's own address is `drop_ip_self_source`.
* **DHCP replies and NAKs (LOW).** The guest's `ciaddr` is ignored in DISCOVER and in a SELECTING REQUEST: RFC 2131 section 4.3.2
  (read through `rfc_read`, paragraph 5 of "DHCPREQUEST message") says `ciaddr` MUST be zero in SELECTING; for DISCOVER the same
  holds by table 5 of that RFC (**unconfirmed**: the table text was not read). The reply goes to `yiaddr` and `chaddr` (or the broadcast
  address), never to a guest-chosen address, and an ACK's `ciaddr` field is zero. A NAK is sent at most once per second of the injected
  clock per `chaddr`, with at most 16 clients tracked (`drop_dhcp_nak_limited`; section 17 replaces refuse-new by evict-oldest, so "16 NAKs per second at most" no longer holds). A NAK is built only
  for a client the peer has a row for, or for a REQUEST that names the peer as server (the code already required this).
* **Clock (LOW).** `now + hold` and `now + lease` saturate; the peer keeps the highest `now` it saw and uses it when given a lower one
  (`PeerCounters::now_regressions`). A lease or offer saturated at `u64::MAX` is expired at `now == u64::MAX` (`now < expires`).

**Pinned assertion changed.** `hvworker-netpeer/src/tests.rs::the_seventeenth_client_is_refused_and_counted` asserted that sixteen
DISCOVERs from sixteen clients fill the pool and the seventeenth gets no offer. With the offer cap only eight unanswered offers
exist, so each client now completes its exchange (a SELECTING REQUEST, ACK checked) before the next; the pool-exhausted assertion,
the sixteen distinct addresses and the 16 offers are unchanged.


## 16. First real exchange (2026-12-19)

A real guest (the host's WSL2 kernel) and the in-process peer exchanged an ARP request and reply, a DHCP DISCOVER and OFFER, and an
ICMP echo request and reply, through the guest's `virtio-pci` network device and the switch. The tree was HEAD `164926c` plus the
uncommitted files of this change (`crates/hvworker-vm/src/initrd_net.rs`, `--initrd builtin-net-probe`).

**The guest program.** `--initrd builtin-net-probe` is `hvworker_vm::initrd_net::net_probe_initrd()`: a static, no-libc x86-64 `/init`
(about 2.7 KiB with its ELF headers of hand-assembled code and data, a read-write-execute segment) plus the `/dev/kmsg` node and `/sbin/poweroff` of the
other helpers. It opens an `AF_PACKET`/`SOCK_RAW` socket (`ETH_P_ALL`, 400 ms receive timeout), waits for `eth0` (`SIOCGIFINDEX`, up to
25 tries 100 ms apart), sets `IFF_UP`, reads the MAC (`SIOCGIFHWADDR`), binds, then sends and waits (8 receives or timeouts per
exchange, the request is sent again after each timeout): (1) ARP who-has 10.0.2.2 from 10.0.2.15, (2) DHCP DISCOVER (UDP 68 to 67,
broadcast, xid `HVNP`), (3) ICMP echo (id 0x4856, 32 bytes) to 10.0.2.2 at the MAC learned from (1). A frame counts as the answer only
if fixed offsets match (ethertype, ARP opcode 2 and sender 10.0.2.2; UDP ports 67 and 68, xid and option 53 = 2; IPv4 protocol 1, source
10.0.2.2, ICMP type 0 and our id). Every result is one line to `/dev/kmsg` (opened per line: the kernel rate-limits a descriptor to ten
records per five seconds), fixed text plus lowercase hexadecimal of the MAC, the interface index, return codes and the offered address.
It then calls `reboot(POWER_OFF)`. The generator is unit-tested (ELF header, size cap, determinism, the cpio members, the frames'
checksums, rip-relative references) and the code was disassembled with capstone (not part of the repository) once to check every
instruction.

**Run 1** (release build, `--kernel wsl --initrd builtin-net-probe --net-switch --net-peer 10.0.2.2 --follow --timestamps --mem-mib 256
--cpus 1 --timeout-secs 45 --shutdown-after 30 --verbose`). The guest console, verbatim (`[host s] [guest s]`):

    [  3.646] [    2.001931] net-probe: start
    [  3.648] [    2.004997] net-probe: ifindex=00000002
    [  3.653] [    2.008248] net-probe: ifup rc=00000000
    [  3.655] [    2.011264] net-probe: mac 020000000001
    [  3.668] [    2.024190] net-probe: bind rc=00000000
    [  3.680] [    2.032392] net-probe: arp reply from 020000000002
    [  3.699] [    2.055127] net-probe: dhcp offer ip 0a00020f
    [  3.702] [    2.057636] net-probe: icmp echo reply
    [  3.705] [    2.061192] net-probe: done
    [  3.708] [    2.064716] ACPI: PM: Preparing to enter system sleep state S5
    [  3.711] [    2.067226] reboot: Power down

The report: `ended: guest powered off after 45392 exits, 3.31s`; `pci device net slot 3: ... driver_ok_seen true notifies [1, 3] ...
("transmitted", 3), ("received", 3), ("dropped_rx", 0), ("dropped_tx_backend", 0), ("rejected_tx", 0)`; `net pump: 145 calls`;
`net switch: frames in 6 out 6 (flooded 3), guest port sent 3 received 3 refused 0`; `net peer: frames 3 replies 3 (arp 1, echo 1,
dhcp offer 1 ack 0 nak 0) drops 0`. The guest sent three frames and received three, one pair per exchange; nothing was refused or
dropped on either side.

**Runs 2 to 4** (the ignored test `crates/hvworker/tests/real_net_probe.rs`, which runs the same command line: the first two runs
failed on a too strict frame-total assertion, the third passed; 3.4 to 5.1 s each): the same four console result lines. The report differed from run 1 in one
way: `net switch: ... guest port sent 4 received 3` and `net peer: frames 4 replies 3 (arp 1, echo 1, dhcp offer 1 ack 0 nak 0) drops
1`, with `drop_not_for_us: 1`. A fourth frame left the guest, addressed to neither the peer's MAC nor the broadcast address. What it
was is **unconfirmed** (a kernel-generated frame once the link is up, for example IPv6 multicast, is the likely reading; no capture was
made). The test therefore asserts the three reply counters and not the frame total.

**What this shows and what it does not.** It shows that on this host kernel the `virtio-net` driver binds the device, `eth0` comes up
with MAC `02:00:00:00:00:01`, a frame the guest transmits reaches the switch, the peer's reply is delivered to a receive buffer and
the guest's socket sees it. Unconfirmed: the DHCP REQUEST and ACK (the probe stops at the OFFER); that the guest's own IP stack
configures an address (the program uses raw frames, not `ip`); anything about a Windows or another Linux guest; checksum offload,
multiple queues or frames above the MTU; long runs. The peer's replies were checked by field matching at fixed offsets, not by a full
parse.


## 17. Second review pass: DHCP budget per source, clock bound, pin capability (2026-12-19)

A second read-only review of the fixes of section 15 (HEAD ec5ce34 and 0053f68) found the points below. Each has a test that fails
without its fix (a one-line mutation in a scratch copy; the list is in the report of this change). Every cap is **chosen**, not
observed.

* **DHCP per-source budget (MED).** The half-pool cap of section 15 limits only *unanswered* offers. A guest that completes DISCOVER and
  a SELECTING REQUEST for 16 chaddr values binds all 16 addresses for `lease_secs` and renews them. The switch now tells the peer which
  port each frame came in on (`Switch::take_with_source`, `SwitchPort::take_with_source`; the existing `take` is unchanged), and the
  peer refuses a new lease to a port that already holds `max(1, pool_size / 4)` rows, bound or offered (`drop_dhcp_source_cap`,
  `Peer::process_frame_from`). A renewal uses an existing row and is never refused by it. A client whose MAC was bound before (at most
  `KNOWN_GOOD_MAX` = 16 remembered, the oldest forgotten first) is exempt from the half-pool offer cap only, not from the per-source
  share. **What this protects and what it does not.** Protected: one port can no longer hold more than a quarter of the pool, so with
  four or more ports the others keep three quarters; with `pool_size` 1 to 3 the share is one row, so a single port can still hold the
  whole 1-address pool. Not protected: several ports used by one guest (each gets its share), a guest that owns every port, and any
  frame given to `Peer::process_frame` without a source (the caller vouches for it and no share applies); a known-good MAC list that a
  hostile guest fills with its own MACs only widens the exemption from the offer cap, which the share still bounds. Section 15's
  statement that one guest "can still hold half the pool for 60 s at a time" is now: at most the share, bound or offered. Tests:
  `hvworker-netpeer/tests/review2.rs`.
* **Clock bound (LOW).** `Peer::poll` and `Peer::process_frame` take the caller's `now` on trust within a bound: a forward step above
  `MAX_NOW_STEP` (2^32 s, the idea of the switch's `MAX_TICK_STEP`) is refused, counted in `PeerCounters::now_jumps_refused`, and the last
  accepted time is used, so one huge `now` can neither freeze the clock at `u64::MAX` nor expire every lease. The clock starts at 0, so
  the first accepted `now` must be below 2^32 (epoch seconds are until 2106). A caller that passed milliseconds would be refused on
  every call and be visible in the counter. The `hvworker` binary passes seconds.
* **NAK table evicts (LOW).** A new client takes the place of the oldest of the `NAK_TABLE` rows instead of being refused when the table
  is full, so a flood of chaddr values cannot keep a real client's NAK from being sent. Memory stays bounded; the number of NAKs per
  second is no longer capped at 16 but is bounded by the replies of one poll (64), as for every other reply, and a client whose row was
  evicted may be told again inside its second.
* **Pin capability (LOW).** `SwitchPort::pin_mac` is no longer public. `SwitchHandle::attach_host()` returns a `HostPort`, the only type
  with `pin_mac`; `Peer::new` takes a `HostPort`, and the guest NIC backends (`SwitchBackend`, `NetvscPort`) take a plain `SwitchPort`, so a
  guest-facing backend cannot pin (a `compile_fail` doctest on `HostPort`). `hvworker::netsim::build` refuses a guest NIC MAC equal to the
  peer's MAC with a message (`build_with_guest_mac`). That a holder of a `SwitchPort` could still be handed a `HostPort` by code in the
  wiring is not prevented: the type separates roles, it is not a security boundary against the host's own code.
* **Late drops are counted per port (LOW).** A frame queued before its source was pinned elsewhere is dropped at forwarding. It is now
  also counted on the sending port as `Counters::dropped_pinned_late` (not part of `dropped_total`, whose frames are not in `rx`), beside
  the switch-wide `pinned_late_dropped`, so a port's `rx` closes against delivered, `egress_full`, filtered, late drops and what is still
  queued. A pinned destination whose egress queue is full counts `egress_full` and is never flooded.

**Pinned assertions changed.** (1) `hvworker-netpeer/src/tests.rs::the_seventeenth_client_is_refused_and_counted`: sixteen clients can no
longer come from one port (share 4), so they come from four ports, four each, and the seventeenth from a fifth; the sixteen distinct
addresses, 16 offers and one `drop_dhcp_pool_exhausted` are unchanged, and `drop_dhcp_source_cap` is asserted zero. (2)
`hostile_guest.rs::naks_are_limited_per_client_and_in_number`: forty NAKs in one second now all go out (`dhcp_naks` 2 + 40, was 2 + 16;
`drop_dhcp_nak_limited` 1, was 1 + 24) because the table evicts; the per-client once-a-second assertions are unchanged. (3)
`hostile_guest.rs::a_clock_that_runs_backwards_or_overflows_cannot_rewind_or_panic` (renamed `..._or_leaps_...`): `now = u64::MAX - 10` used
to be taken and saturate the lease at `u64::MAX`; it is now refused (`now_jumps_refused` 1), the second offer expires at 160 and a
SELECTING at 101 binds to 3701. The regression half of the test is unchanged.

## 18. Not-for-us diagnostic table (2026-12-19)

`docs/regression-2026-12-19.md` anomaly 1: in 5 of 7 net-switch runs the guest sent a fourth frame of 90 bytes that the switch flooded
and the peer counted as `drop_not_for_us`; its destination MAC and ethertype were never captured. `hvworker-netpeer` now keeps a bounded
table of those frames: `Peer::not_for_us()` returns a `NotForUsTable` of at most `NOT_FOR_US_KEYS` (8, **chosen**) distinct keys
(destination MAC, ethertype, whole frame length) with a saturating count each, an `other` counter for frames of a ninth key and a
`short` counter for frames under 14 bytes (these are counted as `drop_runt` by the peer and never reach the table in a run; the table
accepts them so its own contract is total). No payload byte is stored. `hvworker::netsim` prints one extra line after `net peer:
frames ...`, only when `drop_not_for_us` is above zero:

    net peer: not-for-us dst 33:33:00:00:00:02 type 0x86dd len 90 x1; other 0 short 0

(the example values are illustrative, not observed). The line is built from hex digits, decimal numbers and fixed words only. Tests:
`crates/hvworker-netpeer/src/tests.rs` (`the_not_for_us_*`, `a_frame_shorter_than_an_ethernet_header_*`, `the_table_prints_hex_*`) and
`crates/hvworker/src/netsim.rs` (`the_report_names_frames_dropped_as_not_for_us_*`). Next real-guest run: the same command as the
regression run (`--net-switch --net-peer <ip>`; the owner starts it); read the `net peer: not-for-us` line, where a `0x86dd` type to a
`33:33:..` destination would be IPv6 multicast (neighbor or router discovery) and `0x0806` a unicast ARP to another MAC. Unconfirmed
until a run prints it.

## 19. Two guests on one switch (2026-12-19)

Pointer only: `docs/two-guests-2026-12-19.md`. Two partitions in one process were tried; the second partition's `WHvMapGpaRange` is refused
while the first holds a mapping, so no two-guest network run was possible. The switch ledger of such a run was not measured.
